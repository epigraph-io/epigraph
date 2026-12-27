//! The retroactive K10(3) sweep (`sweep_retired_source_bbas`; supersede SPEC
//! §11 K10(3), OD-10; rulings R-178(2), R-179), driven as the real processes
//! an operator runs, on real LOGIN roles.
//!
//! * The ORACLE is the read-only delta binary the operator accepted
//!   (`supersede_belief_delta --items k10-retro`): its report is the sweep's
//!   `--expect`, the sweep deletes exactly the rows it counted, and every
//!   holder's cache after the apply is the value it predicted.
//! * The fixture holds rows the sweep must NOT touch: a RETRACTED row from the
//!   retired source (kept), a live row keyed on one of the retired source's
//!   edges but held by a RETIRED claim (not measured, so not deleted, though
//!   a per-edge delete would take it), and a bystander. One holder is
//!   group-private (the sweep reads and deletes every group's rows).
//! * The dry run writes nothing. A second apply is a no-op with a fresh
//!   measurement and refused with the stale one.
//! * The undo puts every row back bit-identical and every cache back by
//!   compare-and-set; a cache or key written since the sweep is left alone;
//!   a dry-run undo writes nothing; a second undo finds everything as
//!   recorded and writes nothing. An undo that cannot re-insert a row exits 1
//!   and keeps its report (the rows it did re-insert are committed). An undo
//!   that restores only caches writes its own audit row. A holder deleted
//!   since the sweep lands in `missing`; a different row under a deleted
//!   row's id is left alone (`superseded_since_sweep`).
//! * A holder backed on another frame (`kept_other_frame`) keeps its cache;
//!   a re-folded holder ends equal to an untouched twin backed by the same
//!   supporter (an oracle independent of the measurement).
//! * Every guard refuses with nothing written, for the apply AND the undo: no
//!   configured maintenance DSN, an unprivileged login (the dry run too), a
//!   missing agent, an empty reason, a held replay lock, an existing output
//!   path, a plan that differs from the measurement, a holder the measurement
//!   cannot predict (`vacate_possible`), and a belief-mode skew (exit 3).
//! * A failure AFTER the delete (a row's delete faults, a holder's re-fold is
//!   not the predicted value) rolls the whole apply back.
//!
//! The logins are created per test (roles are cluster-global, so each name is
//! unique) and dropped at the end; neither is a superuser. The superuser
//! fixture pool only seeds rows and reads results.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::path::{Path, PathBuf};
use std::process::Command;

use epigraph_db::visibility::Viewer;
use epigraph_db::{MassFunctionRepository, PgPool};
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, ensure_binary_frame, EdgeFactorOutcome};
use uuid::Uuid;

const SWEEP: &str = env!("CARGO_BIN_EXE_sweep_retired_source_bbas");
const DELTA: &str = env!("CARGO_BIN_EXE_supersede_belief_delta");
const NOTHING_ANSWERS: &str = "http://127.0.0.1:9";

// ── processes and logins ───────────────────────────────────────────────────

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("k10-retro-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).expect("create a temp dir");
        Self(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn create_login(pool: &PgPool, parent: &str) -> (String, String) {
    let role = format!("k10r_{}_{}", parent, Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' IN ROLE {parent}"
    ))
    .execute(pool)
    .await
    .expect("create the login");
    let base = fixture::database_url_for(pool).await;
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

struct Logins {
    app_role: String,
    app: String,
    maint_role: String,
    maint: String,
}

impl Logins {
    async fn new(pool: &PgPool) -> Self {
        let (app_role, app) = create_login(pool, "epigraph_app").await;
        let (maint_role, maint) = create_login(pool, "epigraph_maintenance").await;
        Self {
            app_role,
            app,
            maint_role,
            maint,
        }
    }
    async fn drop(self, pool: &PgPool) {
        drop_login(pool, &self.app_role).await;
        drop_login(pool, &self.maint_role).await;
    }
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(&self) -> bool {
        self.code == Some(0)
    }
    fn says(&self, needle: &str) -> bool {
        self.stderr.contains(needle) || self.stdout.contains(needle)
    }
}

impl std::fmt::Display for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "exit {:?}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

/// Run `bin` in `dir` with a cleared environment: the binaries load a `.env`,
/// and an inherited DSN would change what they do.
fn run(bin: &str, dir: &Path, args: &[&str], app: &str, maint: Option<&str>) -> Run {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", app)
        .env("EPIGRAPH_API", NOTHING_ANSWERS)
        .env("RUST_LOG", "warn")
        .args(args)
        .current_dir(dir);
    if let Some(m) = maint {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    let out = cmd.output().expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// The accepted measurement: the delta binary's report, as the operator's
/// S1 pre-count writes it.
fn measure(dir: &TempDir, name: &str, l: &Logins) -> (PathBuf, serde_json::Value) {
    let out = dir.path(name);
    let r = run(
        DELTA,
        &dir.0,
        &["--items", "k10-retro", "--json", out.to_str().unwrap()],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "the measurement runs: {r}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("the report")).expect("JSON");
    (out, v)
}

fn apply_args<'a>(expect: &'a Path, snapshot: &'a Path, agent: &'a str) -> Vec<&'a str> {
    vec![
        "--apply",
        "--expect",
        expect.to_str().unwrap(),
        "--snapshot",
        snapshot.to_str().unwrap(),
        "--acting-agent",
        agent,
        "--reason",
        "k10 retro sweep test",
        "--allow-mode-skew",
    ]
}

// ── the world ──────────────────────────────────────────────────────────────

struct World {
    _scoped: epigraph_db::ScopedPool,
    /// The author of every fixture edge.
    agent: Uuid,
    public: Viewer,
    bypass: fixture::BypassViewer,
    owner: Uuid,
    /// Refuted by the retired claim AND supported by a current one: re-folded.
    refuted: Uuid,
    /// Contradicted by the retired claim alone: left unbacked.
    lonely: Uuid,
    /// A group-private holder of a row from the retired claim: unbacked.
    private_holder: Uuid,
    /// Its row from the retired claim was RETRACTED by its owner: kept.
    kept_row: Uuid,
    /// A live row keyed on the retired claim's edge to `refuted`, held by a
    /// RETIRED claim: not measured, so never deleted.
    stray_row: Uuid,
    bystander: Uuid,
    /// Supported by the same current supporter as `refuted`, over the same
    /// path, and by nothing else: what `refuted`'s re-fold must equal.
    twin: Uuid,
}

async fn believed(pool: &PgPool, agent: Uuid, tag: &str, bel: f64, pl: f64) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, tag).await;
    sqlx::query("UPDATE claims SET belief = $2, plausibility = $3 WHERE id = $1")
        .bind(id)
        .bind(bel)
        .bind(pl)
        .execute(pool)
        .await
        .expect("plant an interval");
    id
}

async fn edge(pool: &PgPool, s: Uuid, t: Uuid, rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(s)
    .bind(t)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("insert edge")
}

async fn wire(pool: &PgPool, viewer: &Viewer, agent: Uuid, s: Uuid, t: Uuid, rel: &str) -> Uuid {
    let e = edge(pool, s, t, rel).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let out = auto_wire_ds_for_edge(&mut conn, viewer, e, agent, s, t, rel)
        .await
        .expect("auto-wire");
    assert_eq!(
        out,
        EdgeFactorOutcome::Wired,
        "PREMISE: {rel} {s}->{t} wires"
    );
    e
}

async fn stamp(conn: &mut sqlx::PgConnection, pool: &PgPool, agent: Uuid) {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    let csv = |g: &[Uuid]| g.iter().map(Uuid::to_string).collect::<Vec<_>>().join(",");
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
    .expect("stamp the session");
}

async fn owned_claim(pool: &PgPool, owner: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(tag)
    .bind(&hash)
    .bind(owner)
    .bind(group)
    .execute(pool)
    .await
    .expect("a public claim owned by the owner's group");
    id
}

async fn row_on(pool: &PgPool, edge: Uuid, holder: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1 AND claim_id = $2",
    )
    .bind(edge)
    .bind(holder)
    .fetch_one(pool)
    .await
    .expect("the edge row")
}

async fn retire(pool: &PgPool, id: Uuid) {
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("retire by a plain flip");
}

async fn world(pool: &PgPool) -> World {
    let (scoped, bypass) = fixture::bypass(pool).await;
    let public = fixture::public_viewer(pool).await;
    let (agent, _) = fixture::seed_agent_with_group(pool, "k10r-author").await;
    let (owner, group) = fixture::seed_agent_with_group(pool, "k10r-owner").await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &public)
        .await
        .expect("binary frame");

    let retired = believed(pool, agent, "k10r refuter", 0.9, 0.95).await;
    let supporter = believed(pool, agent, "k10r supporter", 0.6, 0.7).await;
    let refuted = fixture::seed_public_claim(pool, agent, "k10r refuted").await;
    let lonely = fixture::seed_public_claim(pool, agent, "k10r lonely").await;
    let kept_holder = owned_claim(pool, owner, group, "k10r kept holder").await;
    let refuting = wire(pool, &public, agent, retired, refuted, "refutes").await;
    wire(pool, &public, agent, supporter, refuted, "supports").await;
    wire(pool, &public, agent, retired, lonely, "contradicts").await;
    let kept_edge = wire(pool, &public, agent, retired, kept_holder, "contradicts").await;
    let (pagent, pgroup) = fixture::seed_agent_with_group(pool, "k10r-private").await;
    let private_holder = fixture::seed_group_claim(pool, pagent, pgroup, "k10r private").await;
    wire(pool, &bypass, agent, retired, private_holder, "refutes").await;

    // The owner retracts its row through the real repository path: kept.
    let kept_row = row_on(pool, kept_edge, kept_holder).await;
    let p = pool.clone();
    let retracted = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, owner).await;
        let r =
            MassFunctionRepository::retract_conn(&mut conn, kept_row, "k10r fixture", None).await;
        (conn, r)
    })
    .await
    .expect("the owner retracts the row");
    assert_eq!(retracted.status.as_str(), "retracted", "PREMISE");

    // A live row keyed on the refuting edge, held by a claim that is then
    // retired: on the retired source's edge, but not measured.
    let stray_holder = fixture::seed_public_claim(pool, agent, "k10r stray holder").await;
    let mut conn = pool.acquire().await.expect("acquire");
    MassFunctionRepository::store_in_slot(
        &mut *conn,
        stray_holder,
        frame,
        Some(agent),
        epigraph_db::BbaSlot::Edge(refuting),
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("edge_factor"),
        Some(0.9),
        Some("contradicts"),
        "cross",
        None,
    )
    .await
    .expect("the stray row");
    drop(conn);
    let stray_row = row_on(pool, refuting, stray_holder).await;
    retire(pool, stray_holder).await;

    // The retirement the K10(2) arm never saw.
    retire(pool, retired).await;

    // A bystander no selection touches.
    let s2 = believed(pool, agent, "k10r bystander supporter", 0.8, 0.9).await;
    let bystander = fixture::seed_public_claim(pool, agent, "k10r bystander").await;
    wire(pool, &public, agent, s2, bystander, "supports").await;

    // The control: `refuted`'s supporter alone, never touched by a sweep.
    let twin = fixture::seed_public_claim(pool, agent, "k10r twin").await;
    wire(pool, &public, agent, supporter, twin, "supports").await;

    World {
        _scoped: scoped,
        agent,
        public,
        bypass,
        owner,
        refuted,
        lonely,
        private_holder,
        kept_row,
        stray_row,
        bystander,
        twin,
    }
}

// ── reads ──────────────────────────────────────────────────────────────────

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// Everything a run could write: every BBA row exactly, every cache exactly
/// (float8 text is exact), and the audit table's size.
async fn footprint(pool: &PgPool) -> (String, String, i64) {
    let rows: String = sqlx::query_scalar(
        "SELECT COALESCE(md5(string_agg(to_jsonb(m.*)::text, '|' ORDER BY m.id)), '') \
           FROM mass_functions m",
    )
    .fetch_one(pool)
    .await
    .expect("rows");
    let caches: String = sqlx::query_scalar(
        "SELECT COALESCE(md5(string_agg(concat_ws(',', id, belief, plausibility, \
                pignistic_prob, mass_on_empty, mass_on_missing, belief_frame_id, classification), \
                '|' ORDER BY id)), '') FROM claims",
    )
    .fetch_one(pool)
    .await
    .expect("caches");
    let events = count(pool, "SELECT count(*) FROM security_events").await;
    (rows, caches, events)
}

async fn exists(pool: &PgPool, row: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mass_functions WHERE id = $1)")
        .bind(row)
        .fetch_one(pool)
        .await
        .expect("exists")
}

type Cache = (Option<f64>, Option<f64>, Option<f64>);

async fn cache(pool: &PgPool, id: Uuid) -> Cache {
    sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read cache")
}

fn close(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-12,
        (None, None) => true,
        _ => false,
    }
}

fn block(report: &serde_json::Value) -> &serde_json::Value {
    &report["k10_retro"]
}

fn claim(report: &serde_json::Value, id: Uuid) -> &serde_json::Value {
    block(report)["delta"]["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .find(|c| c["id"] == id.to_string())
        .unwrap_or_else(|| panic!("{id} is in the measurement: {report}"))
}

fn f(v: &serde_json::Value) -> Option<f64> {
    v.as_f64()
}

/// The ids the selection names, read straight from the database.
async fn selected(pool: &PgPool) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = epigraph_engine::supersede_delta::retired_source_edge_bbas(
        &mut pool.acquire().await.expect("acquire"),
        None,
    )
    .await
    .expect("the selection")
    .into_iter()
    .map(|r| r.mass_function_id)
    .collect();
    ids.sort();
    ids
}

// ── tests ──────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn the_sweep_applies_exactly_the_measured_rows_and_the_undo_puts_them_back(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();

    let planned = selected(&pool).await;
    assert_eq!(
        planned.len(),
        3,
        "PREMISE: refuted, lonely and the private holder"
    );
    assert!(
        !planned.contains(&w.kept_row) && !planned.contains(&w.stray_row),
        "PREMISE"
    );
    let (k0, report) = measure(&dir, "k0.json", &l);
    assert_eq!(block(&report)["live_rows"], 3, "{report}");
    assert_eq!(
        claim(&report, w.refuted)["outcome"],
        "recomputed",
        "PREMISE"
    );
    assert_eq!(claim(&report, w.lonely)["outcome"], "unbacked", "PREMISE");
    assert_eq!(
        claim(&report, w.private_holder)["outcome"],
        "unbacked",
        "PREMISE"
    );
    let start = footprint(&pool).await;
    let bystander = cache(&pool, w.bystander).await;

    // The dry run: the exact rows, the measurement's own block, nothing written.
    let r = run(
        SWEEP,
        &dir.0,
        &["--expect", k0.to_str().unwrap()],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let plan: serde_json::Value = serde_json::from_str(&r.stdout).expect("the plan is JSON");
    assert_eq!(plan["dry_run"], true);
    assert_eq!(plan["matches_expect"], true, "{plan}");
    let mut rows: Vec<Uuid> = plan["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["mass_function_id"].as_str().unwrap().parse().unwrap())
        .collect();
    rows.sort();
    assert_eq!(
        rows, planned,
        "the dry run prints exactly the measured rows"
    );
    assert_eq!(footprint(&pool).await, start, "the dry run wrote something");

    // The apply.
    let snap = dir.path("snap.json");
    let cascade_rows = "SELECT count(*) FROM security_events WHERE event_type LIKE 'cascade.%'";
    let cascade_before = count(&pool, cascade_rows).await;
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    for id in &planned {
        assert!(
            !exists(&pool, *id).await,
            "{id} was measured and is still there"
        );
    }
    assert!(
        exists(&pool, w.kept_row).await,
        "the retracted row was deleted"
    );
    assert!(
        exists(&pool, w.stray_row).await,
        "a row the measurement did not select (held by a retired claim) was deleted"
    );
    for id in [w.refuted, w.lonely, w.private_holder] {
        let new = &claim(&report, id)["new"];
        let (b, pl, p) = cache(&pool, id).await;
        assert!(
            close(b, f(&new["belief"]))
                && close(pl, f(&new["plausibility"]))
                && close(p, f(&new["betp"])),
            "{id}: the sweep wrote ({b:?}, {pl:?}, {p:?}); the measurement predicted {new}"
        );
    }
    assert_eq!(
        cache(&pool, w.bystander).await,
        bystander,
        "the bystander moved"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM security_events WHERE event_type = 'k10_retro.sweep_applied' \
              AND agent_id IS NULL"
        )
        .await,
        1,
        "one agent-less audit row"
    );
    assert_eq!(
        count(&pool, cascade_rows).await,
        cascade_before,
        "the sweep wrote a cascade.* row, which the replay would read"
    );
    let snapshot: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&snap).expect("the snapshot")).unwrap();
    assert_eq!(
        snapshot["deleted"].as_array().unwrap().len(),
        3,
        "{snapshot}"
    );
    assert_eq!(
        snapshot["caches"].as_array().unwrap().len(),
        3,
        "{snapshot}"
    );
    assert_eq!(snapshot["acting_agent"], agent);
    let (_, after) = measure(&dir, "k0-after.json", &l);
    assert_eq!(block(&after)["live_rows"], 0, "{after}");
    let swept = footprint(&pool).await;

    // Again: refused with the stale measurement, a no-op with a fresh one.
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &dir.path("snap-stale.json"), &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(!r.ok(), "a stale measurement was accepted: {r}");
    assert!(r.says("differs from the accepted measurement"), "{r}");
    assert!(
        !dir.path("snap-stale.json").exists(),
        "a refused run left its snapshot"
    );
    assert_eq!(footprint(&pool).await, swept);
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&dir.path("k0-after.json"), &dir.path("snap-2.json"), &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    assert_eq!(
        footprint(&pool).await,
        swept,
        "a second apply wrote something"
    );

    // A dry-run undo writes nothing.
    let r = run(
        SWEEP,
        &dir.0,
        &["--undo", snap.to_str().unwrap(), "--dry-run"],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    assert!(
        r.says("restored=3"),
        "the dry run reports what it would restore: {r}"
    );
    assert_eq!(
        footprint(&pool).await,
        swept,
        "the dry-run undo wrote something"
    );

    // The undo: every row bit-identical, every cache exact.
    let r = run(
        SWEEP,
        &dir.0,
        &[
            "--undo",
            snap.to_str().unwrap(),
            "--acting-agent",
            &agent,
            "--reason",
            "k10 retro undo test",
            "--allow-mode-skew",
        ],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let (rows, caches, _) = footprint(&pool).await;
    assert_eq!(
        (rows, caches),
        (start.0.clone(), start.1.clone()),
        "the undo is not exact"
    );
    let undone_rows =
        "SELECT count(*) FROM security_events WHERE event_type = 'k10_retro.sweep_undone'";
    assert_eq!(count(&pool, undone_rows).await, 1);
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'k10_retro.sweep_undone'",
    )
    .fetch_one(&pool)
    .await
    .expect("the undo's audit row");
    assert_eq!(details["reason"], "k10 retro undo test", "{details}");
    assert_eq!(details["acting_agent"], agent, "{details}");
    assert!(
        snapshot["audit_event_id"].is_string(),
        "PREMISE: the apply's audit id: {snapshot}"
    );
    assert_eq!(
        details["undoes"], snapshot["audit_event_id"],
        "the undo's audit row names the apply it undoes: {details}"
    );
    let undone = footprint(&pool).await;

    // A second undo (what an operator runs when a COMMIT's answer was lost):
    // every row and cache is found as recorded, nothing is written, and no
    // second audit row appears. Then the same as a dry run.
    let holders = {
        let mut h = vec![
            w.refuted.to_string(),
            w.lonely.to_string(),
            w.private_holder.to_string(),
        ];
        h.sort();
        h
    };
    let strings = |v: &serde_json::Value| -> Vec<String> {
        let mut out: Vec<String> = v
            .as_array()
            .unwrap_or_else(|| panic!("an array: {v}"))
            .iter()
            .map(|x| x.as_str().expect("an id").to_string())
            .collect();
        out.sort();
        out
    };
    for (name, dry) in [("undo-again.json", false), ("undo-again-dry.json", true)] {
        let again = dir.path(name);
        let mut args = vec![
            "--undo",
            snap.to_str().unwrap(),
            "--report",
            again.to_str().unwrap(),
            "--acting-agent",
            &agent,
            "--reason",
            "k10 retro second undo test",
            "--allow-mode-skew",
        ];
        if dry {
            args.push("--dry-run");
        }
        let r = run(SWEEP, &dir.0, &args, &l.app, Some(&l.maint));
        assert!(r.ok(), "{name}: {r}");
        let out: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&again).expect("the report"))
                .expect("JSON");
        assert_eq!(
            out["rows"]["already_restored"].as_array().map(Vec::len),
            Some(3),
            "{name}: every row is found as stored: {out}"
        );
        for bucket in ["restored", "superseded_since_sweep", "missing", "failed"] {
            assert_eq!(
                out["rows"][bucket].as_array().map(Vec::len),
                Some(0),
                "{name}: rows.{bucket}: {out}"
            );
        }
        assert_eq!(
            strings(&out["caches"]["already_restored"]),
            holders,
            "{name}: every cache is found as recorded: {out}"
        );
        assert_eq!(
            strings(&out["caches"]["restored"]),
            Vec::<String>::new(),
            "{out}"
        );
        assert_eq!(
            strings(&out["caches_held_back"]),
            Vec::<String>::new(),
            "{out}"
        );
        assert_eq!(
            footprint(&pool).await,
            undone,
            "{name}: a second undo wrote something"
        );
        assert_eq!(
            count(&pool, undone_rows).await,
            1,
            "{name}: a second audit row"
        );
    }

    // And the measurement is the accepted one again.
    let r = run(
        SWEEP,
        &dir.0,
        &["--expect", k0.to_str().unwrap()],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    l.drop(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_leaves_what_was_written_since_the_sweep_alone(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, _) = measure(&dir, "k0.json", &l);
    let snap = dir.path("snap.json");
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    assert!(snap.exists(), "the apply wrote no snapshot: {r}");
    let snapshot: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&snap).unwrap()).unwrap();
    let deleted = |holder: Uuid| -> serde_json::Value {
        snapshot["deleted"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["holder_id"] == holder.to_string())
            .cloned()
            .expect("a deleted row of the holder")
    };

    // Since the sweep: another writer re-folded `lonely`'s cache, and a new
    // row took the private holder's deleted row's key.
    sqlx::query("UPDATE claims SET belief = 0.25, plausibility = 0.5 WHERE id = $1")
        .bind(w.lonely)
        .execute(&pool)
        .await
        .unwrap();
    let image: String = deleted(w.private_holder)["row"]
        .as_str()
        .unwrap()
        .to_string();
    let new_row: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses) \
         SELECT r.claim_id, r.frame_id, r.source_agent_id, r.slot_kind, r.slot_id, \
                '{\"0,1\": 1.0}'::jsonb \
           FROM jsonb_populate_record(NULL::mass_functions, $1::jsonb) r RETURNING id",
    )
    .bind(&image)
    .fetch_one(&pool)
    .await
    .expect("a row at the deleted row's key");
    let private_cache = cache(&pool, w.private_holder).await;

    let report = dir.path("undo.json");
    let r = run(
        SWEEP,
        &dir.0,
        &[
            "--undo",
            snap.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
            "--acting-agent",
            &agent,
            "--reason",
            "k10 retro undo test",
            "--allow-mode-skew",
        ],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let out: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    let ids = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    };
    let private_row = deleted(w.private_holder)["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        ids(&out["rows"]["superseded_since_sweep"]),
        vec![private_row.clone()],
        "{out}"
    );
    assert_eq!(
        out["rows"]["restored"].as_array().unwrap().len(),
        2,
        "{out}"
    );
    assert!(
        !exists(&pool, private_row.parse().unwrap()).await,
        "the deleted row came back over a newer row at its key"
    );
    assert!(exists(&pool, new_row).await, "the newer row was removed");
    assert_eq!(
        ids(&out["caches_held_back"]),
        vec![w.private_holder.to_string()],
        "a holder whose row did not come back keeps its cache: {out}"
    );
    assert_eq!(cache(&pool, w.private_holder).await, private_cache);
    assert_eq!(
        ids(&out["caches"]["superseded_since_wave"]),
        vec![w.lonely.to_string()],
        "{out}"
    );
    let (b, pl, _) = cache(&pool, w.lonely).await;
    assert_eq!(
        (b, pl),
        (Some(0.25), Some(0.5)),
        "a cache written since was overwritten"
    );
    assert_eq!(
        ids(&out["caches"]["restored"]),
        vec![w.refuted.to_string()],
        "{out}"
    );
    l.drop(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_sweep_refuses_without_a_configured_privileged_maintenance_login(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, _) = measure(&dir, "k0.json", &l);
    let start = footprint(&pool).await;
    let snap = dir.path("snap.json");

    // No MAINTENANCE_DATABASE_URL: the application DSN is never used.
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.maint,
        None,
    );
    assert!(!r.ok(), "{r}");
    assert!(
        r.says("runs only on an explicitly configured MAINTENANCE_DATABASE_URL"),
        "{r}"
    );
    // The dry run reads every group's rows, so it refuses the same way.
    let r = run(SWEEP, &dir.0, &[], &l.maint, None);
    assert!(!r.ok(), "{r}");
    assert!(
        r.says("explicitly configured MAINTENANCE_DATABASE_URL"),
        "{r}"
    );

    // A login that cannot bypass row security, as the maintenance DSN.
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.app),
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("does not satisfy epigraph_bypass()"), "{r}");

    assert_eq!(
        footprint(&pool).await,
        start,
        "a refused run wrote something"
    );
    assert!(!snap.exists(), "a refused run left its snapshot");
    l.drop(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_refuses_every_missing_precondition_and_writes_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, report) = measure(&dir, "k0.json", &l);
    let start = footprint(&pool).await;
    let maint = Some(l.maint.as_str());
    let snap = dir.path("snap.json");

    // No --expect: clap refuses before anything runs.
    let r = run(
        SWEEP,
        &dir.0,
        &[
            "--apply",
            "--snapshot",
            snap.to_str().unwrap(),
            "--acting-agent",
            &agent,
            "--reason",
            "x",
            "--allow-mode-skew",
        ],
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("--expect"), "{r}");

    // An agent that does not exist.
    let ghost = Uuid::new_v4().to_string();
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &ghost),
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("is not an agent"), "{r}");
    assert!(!snap.exists(), "a refused run left its snapshot");

    // An empty reason.
    let mut args = apply_args(&k0, &snap, &agent);
    let at = args.iter().position(|a| *a == "--reason").unwrap();
    args[at + 1] = "  ";
    let r = run(SWEEP, &dir.0, &args, &l.app, maint);
    assert!(!r.ok(), "{r}");
    assert!(r.says("non-empty --reason"), "{r}");

    // A snapshot path that already exists: refused before the database.
    std::fs::write(&snap, "keep me").unwrap();
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert_eq!(
        std::fs::read_to_string(&snap).unwrap(),
        "keep me",
        "overwritten"
    );
    std::fs::remove_file(&snap).unwrap();

    // Another maintenance run holds the replay lock.
    let mut holder = pool.acquire().await.unwrap();
    let key = epigraph_db::repos::maintenance_lock::REPLAY_LOCK_KEY;
    assert!(
        epigraph_db::repos::maintenance_lock::try_take(&mut holder, key)
            .await
            .unwrap()
    );
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        maint,
    );
    assert!(
        epigraph_db::repos::maintenance_lock::release(&mut holder, key)
            .await
            .unwrap()
    );
    drop(holder);
    assert!(!r.ok(), "{r}");
    assert!(r.says("holds its lock"), "{r}");
    assert!(!snap.exists(), "a refused run left its snapshot");

    // A measurement the plan differs from: a count, then one served value.
    let mut drifted = report.clone();
    drifted["k10_retro"]["live_rows"] = serde_json::json!(4);
    let bad = dir.path("k0-count.json");
    std::fs::write(&bad, drifted.to_string()).unwrap();
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&bad, &snap, &agent),
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(
        r.says("k10_retro.live_rows"),
        "the difference is named: {r}"
    );
    assert!(!snap.exists(), "a refused run left its snapshot");
    let mut drifted = report.clone();
    let claims = drifted["k10_retro"]["delta"]["claims"]
        .as_array_mut()
        .unwrap();
    let old = claims[0]["old"]["betp"].as_f64().unwrap_or(0.5);
    claims[0]["old"]["betp"] = serde_json::json!(old + 1e-6);
    let bad = dir.path("k0-value.json");
    std::fs::write(&bad, drifted.to_string()).unwrap();
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&bad, &snap, &agent),
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("old.betp"), "the difference is named: {r}");
    // The same drift fails the dry run's comparison too (exit 1).
    let r = run(
        SWEEP,
        &dir.0,
        &["--expect", bad.to_str().unwrap()],
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("\"matches_expect\": false"), "{r}");

    // A belief-mode skew (nothing answers at EPIGRAPH_API): exit 3.
    let mut args = apply_args(&k0, &snap, &agent);
    args.retain(|a| *a != "--allow-mode-skew");
    let r = run(SWEEP, &dir.0, &args, &l.app, maint);
    assert_eq!(r.code, Some(3), "{r}");

    assert_eq!(
        footprint(&pool).await,
        start,
        "a refused run wrote something"
    );
    assert!(!snap.exists(), "a refused run left its snapshot");
    // Every refusal above left the measured rows in place.
    assert_eq!(selected(&pool).await.len(), 3);
    l.drop(&pool).await;
}

/// The undo reports left next to `snap` under the default name
/// (`<snapshot>.undo-<stamp>[-dry-run].json`).
fn undo_reports(dir: &TempDir, snap: &Path) -> Vec<PathBuf> {
    let prefix = format!(
        "{}.undo-",
        snap.file_name().and_then(|n| n.to_str()).expect("a name")
    );
    std::fs::read_dir(&dir.0)
        .expect("read the temp dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect()
}

fn owned(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// A writing undo of `snap`, optionally without the agent, the reason or the
/// mode-skew override.
fn undo_args(snap: &Path, agent: Option<&str>, reason: Option<&str>, skew: bool) -> Vec<String> {
    let mut a = vec!["--undo".to_string(), snap.to_str().unwrap().to_string()];
    if let Some(agent) = agent {
        a.extend(["--acting-agent".to_string(), agent.to_string()]);
    }
    if let Some(reason) = reason {
        a.extend(["--reason".to_string(), reason.to_string()]);
    }
    if skew {
        a.push("--allow-mode-skew".to_string());
    }
    a
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_refuses_every_missing_precondition_and_writes_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, _) = measure(&dir, "k0.json", &l);
    let gone = selected(&pool).await;
    assert_eq!(gone.len(), 3, "PREMISE");
    let snap = dir.path("snap.json");
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "PREMISE: the apply: {r}");
    let swept = footprint(&pool).await;
    let maint = Some(l.maint.as_str());

    // Each refused run: nothing written, no undo report left, the swept rows
    // still gone.
    let check = |case: &'static str| {
        let (pool, dir, snap, swept, gone) = (&pool, &dir, &snap, &swept, &gone);
        async move {
            assert_eq!(
                &footprint(pool).await,
                swept,
                "{case}: a refused run wrote something"
            );
            assert_eq!(
                undo_reports(dir, snap),
                Vec::<PathBuf>::new(),
                "{case}: a refused run left its undo report"
            );
            for id in gone {
                assert!(!exists(pool, *id).await, "{case}: {id} came back");
            }
        }
    };

    // No --acting-agent.
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_args(&snap, None, Some("undo test"), true)),
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("--acting-agent"), "{r}");
    check("no agent").await;

    // An agent that does not exist.
    let ghost = Uuid::new_v4().to_string();
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_args(&snap, Some(&ghost), Some("undo test"), true)),
        &l.app,
        maint,
    );
    assert!(!r.ok(), "{r}");
    assert!(r.says("is not an agent"), "{r}");
    check("ghost agent").await;

    // A blank reason, and none.
    for reason in [Some("  "), None] {
        let r = run(
            SWEEP,
            &dir.0,
            &owned(&undo_args(&snap, Some(&agent), reason, true)),
            &l.app,
            maint,
        );
        assert!(!r.ok(), "{r}");
        assert!(r.says("non-empty --reason"), "{r}");
        check("reason").await;
    }

    // Another maintenance run holds the replay lock.
    let mut holder = pool.acquire().await.unwrap();
    let key = epigraph_db::repos::maintenance_lock::REPLAY_LOCK_KEY;
    assert!(
        epigraph_db::repos::maintenance_lock::try_take(&mut holder, key)
            .await
            .unwrap()
    );
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_args(&snap, Some(&agent), Some("undo test"), true)),
        &l.app,
        maint,
    );
    assert!(
        epigraph_db::repos::maintenance_lock::release(&mut holder, key)
            .await
            .unwrap()
    );
    drop(holder);
    assert!(!r.ok(), "{r}");
    assert!(r.says("holds its lock"), "{r}");
    check("replay lock").await;

    // A belief-mode skew (nothing answers at EPIGRAPH_API): exit 3.
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_args(&snap, Some(&agent), Some("undo test"), false)),
        &l.app,
        maint,
    );
    assert_eq!(r.code, Some(3), "{r}");
    check("mode skew").await;

    // An explicit --report path that already exists: refused, not overwritten.
    let existing = dir.path("undo-existing.json");
    std::fs::write(&existing, "keep me").unwrap();
    let mut args = undo_args(&snap, Some(&agent), Some("undo test"), true);
    args.extend([
        "--report".to_string(),
        existing.to_str().unwrap().to_string(),
    ]);
    let r = run(SWEEP, &dir.0, &owned(&args), &l.app, maint);
    assert!(!r.ok(), "{r}");
    assert_eq!(
        std::fs::read_to_string(&existing).unwrap(),
        "keep me",
        "the existing report was overwritten"
    );
    std::fs::remove_file(&existing).unwrap();
    check("existing report").await;

    // No MAINTENANCE_DATABASE_URL: the application DSN is never used.
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_args(&snap, Some(&agent), Some("undo test"), true)),
        &l.maint,
        None,
    );
    assert!(!r.ok(), "{r}");
    assert!(
        r.says("explicitly configured MAINTENANCE_DATABASE_URL"),
        "{r}"
    );
    check("no maintenance DSN").await;

    // A login that cannot bypass row security, as the maintenance DSN: the
    // writing undo, the dry-run undo, and the sweep's dry run (an
    // RLS-filtered plan would silently drop the group-private holder).
    let mut dry_undo = undo_args(&snap, None, None, false);
    dry_undo.push("--dry-run".to_string());
    for (case, args) in [
        (
            "unprivileged undo",
            undo_args(&snap, Some(&agent), Some("undo test"), true),
        ),
        ("unprivileged dry-run undo", dry_undo),
        (
            "unprivileged dry run",
            vec!["--expect".to_string(), k0.to_str().unwrap().to_string()],
        ),
    ] {
        let r = run(SWEEP, &dir.0, &owned(&args), &l.app, Some(&l.app));
        assert!(!r.ok(), "{case}: {r}");
        assert!(r.says("does not satisfy epigraph_bypass()"), "{case}: {r}");
        check(case).await;
    }

    // CONTROL: the snapshot every refusal above was given is a good one.
    let report = dir.path("undo-control.json");
    let mut args = undo_args(&snap, Some(&agent), Some("undo test"), true);
    args.extend(["--report".to_string(), report.to_str().unwrap().to_string()]);
    let r = run(SWEEP, &dir.0, &owned(&args), &l.app, maint);
    assert!(r.ok(), "{r}");
    for id in &gone {
        assert!(exists(&pool, *id).await, "{id} did not come back");
    }
    l.drop(&pool).await;
}

/// Install a fixture trigger (a plpgsql SECURITY INVOKER function, executable
/// by every login) on `table`; [`drop_fault`] removes it.
async fn install_fault(pool: &PgPool, name: &str, timing: &str, table: &str, body: &str) {
    for sql in [
        format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN {body} END $f$"
        ),
        format!("GRANT EXECUTE ON FUNCTION {name}() TO PUBLIC"),
        format!("CREATE TRIGGER {name} {timing} ON {table} FOR EACH ROW EXECUTE FUNCTION {name}()"),
    ] {
        sqlx::query(&sql)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

async fn drop_fault(pool: &PgPool, name: &str, table: &str) {
    for sql in [
        format!("DROP TRIGGER {name} ON {table}"),
        format!("DROP FUNCTION {name}()"),
    ] {
        sqlx::query(&sql)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_failure_after_the_delete_rolls_the_whole_apply_back(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, report) = measure(&dir, "k0.json", &l);
    let planned = selected(&pool).await;
    assert_eq!(planned.len(), 3, "PREMISE");
    let start = footprint(&pool).await;
    let snap = dir.path("snap.json");

    // Fault 1: the DELETE of ONE planned row raises. Its edge rolls back to
    // its savepoint and the repair records the error; the other edges'
    // deletes have run inside the outer transaction, which must not commit.
    let faulty: Uuid =
        sqlx::query_scalar("SELECT id FROM mass_functions WHERE claim_id = $1 AND id = ANY($2)")
            .bind(w.lonely)
            .bind(&planned)
            .fetch_one(&pool)
            .await
            .expect("lonely's planned row");
    install_fault(
        &pool,
        "k10r_fault_delete",
        "BEFORE DELETE",
        "mass_functions",
        &format!(
            "IF OLD.id = '{faulty}'::uuid THEN RAISE EXCEPTION 'k10r injected delete fault'; \
             END IF; RETURN OLD;"
        ),
    )
    .await;
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    drop_fault(&pool, "k10r_fault_delete", "mass_functions").await;
    assert_eq!(r.code, Some(1), "{r}");
    assert!(r.says("the sweep's repair reported"), "{r}");
    assert!(r.says("k10r injected delete fault"), "{r}");
    assert_eq!(
        footprint(&pool).await,
        start,
        "a delete fault: the other edges' deletes were committed"
    );
    assert!(!snap.exists(), "a rolled-back apply left its snapshot");
    assert_eq!(selected(&pool).await, planned);

    // Fault 2: every delete succeeds but `refuted`'s re-fold is not the
    // predicted value (a BEFORE UPDATE trigger halves its belief).
    let predicted = f(&claim(&report, w.refuted)["new"]["belief"]).expect("a predicted belief");
    assert!(
        predicted > 0.05,
        "PREMISE: halving the belief is a real change: {predicted}"
    );
    install_fault(
        &pool,
        "k10r_fault_cache",
        "BEFORE UPDATE",
        "claims",
        &format!(
            "IF NEW.id = '{}'::uuid AND NEW.belief IS NOT NULL THEN \
             NEW.belief := NEW.belief / 2; END IF; RETURN NEW;",
            w.refuted
        ),
    )
    .await;
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    drop_fault(&pool, "k10r_fault_cache", "claims").await;
    assert_eq!(r.code, Some(1), "{r}");
    assert!(r.says("not what the measurement predicted"), "{r}");
    assert!(r.says(&w.refuted.to_string()), "the holder is named: {r}");
    assert_eq!(
        footprint(&pool).await,
        start,
        "a mispredicted holder: the sweep was committed"
    );
    assert!(!snap.exists(), "a rolled-back apply left its snapshot");
    assert_eq!(selected(&pool).await, planned);

    // CONTROL: without the faults, the same apply goes through.
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    assert_eq!(selected(&pool).await, Vec::<Uuid>::new());
    l.drop(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_holder_the_measurement_cannot_predict_refuses_the_apply(pool: PgPool) {
    let w = world(&pool).await;
    // A PUBLIC current holder with one live row from a newly retired public
    // source, and its only other binary-frame row from a GROUP-PRIVATE
    // source: that row may not enter a public claim's cache (R-22), so the
    // fold without the swept row admits nothing and the measurement cannot
    // predict the cache (`vacate_possible`).
    let source = believed(&pool, w.agent, "k10r vacate source", 0.9, 0.95).await;
    let vacate = fixture::seed_public_claim(&pool, w.agent, "k10r vacate holder").await;
    wire(&pool, &w.public, w.agent, source, vacate, "refutes").await;
    let (pagent, pgroup) = fixture::seed_agent_with_group(&pool, "k10r-vacate-private").await;
    let private_source =
        fixture::seed_group_claim(&pool, pagent, pgroup, "k10r vacate private source").await;
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.8 WHERE id = $1")
        .bind(private_source)
        .execute(&pool)
        .await
        .expect("plant an interval");
    wire(
        &pool,
        &w.bypass,
        w.agent,
        private_source,
        vacate,
        "supports",
    )
    .await;
    retire(&pool, source).await;

    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, report) = measure(&dir, "k0.json", &l);
    assert_eq!(
        claim(&report, vacate)["outcome"],
        "vacate_possible",
        "PREMISE: {report}"
    );
    let planned = selected(&pool).await;
    assert_eq!(
        planned.len(),
        4,
        "PREMISE: the world's 3 and the vacate holder's"
    );
    let start = footprint(&pool).await;
    let snap = dir.path("snap.json");

    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(!r.ok(), "an unpredicted holder was swept: {r}");
    assert!(r.says("vacate_possible"), "{r}");
    assert!(r.says(&vacate.to_string()), "the holder is named: {r}");
    assert_eq!(
        footprint(&pool).await,
        start,
        "a refused run wrote something"
    );
    assert!(!snap.exists(), "a refused run left its snapshot");
    assert_eq!(selected(&pool).await, planned);

    // The dry run still prints the plan, and it matches the measurement.
    let r = run(
        SWEEP,
        &dir.0,
        &["--expect", k0.to_str().unwrap()],
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let plan: serde_json::Value = serde_json::from_str(&r.stdout).expect("the plan is JSON");
    assert_eq!(plan["matches_expect"], true, "{plan}");
    assert_eq!(plan["rows"].as_array().map(Vec::len), Some(4), "{plan}");
    l.drop(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_that_cannot_reinsert_a_row_exits_1_and_keeps_its_report(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, _) = measure(&dir, "k0.json", &l);
    let snap = dir.path("snap.json");
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "PREMISE: the apply: {r}");

    // `lonely`'s stored image now names a frame that does not exist, so its
    // re-insert fails (foreign key) while its siblings' succeed.
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&snap).unwrap()).unwrap();
    let deleted = snapshot["deleted"].as_array_mut().unwrap();
    let at = deleted
        .iter()
        .position(|d| d["holder_id"] == w.lonely.to_string())
        .expect("lonely's deleted row");
    let broken: Uuid = deleted[at]["id"].as_str().unwrap().parse().unwrap();
    let siblings: Vec<Uuid> = deleted
        .iter()
        .filter(|d| d["holder_id"] != w.lonely.to_string())
        .map(|d| d["id"].as_str().unwrap().parse().unwrap())
        .collect();
    assert_eq!(siblings.len(), 2, "PREMISE");
    let mut image: serde_json::Value =
        serde_json::from_str(deleted[at]["row"].as_str().unwrap()).unwrap();
    image["frame_id"] = serde_json::json!(Uuid::new_v4());
    deleted[at]["row"] = serde_json::json!(image.to_string());
    let edited = dir.path("snap-edited.json");
    std::fs::write(&edited, snapshot.to_string()).unwrap();
    let lonely_cache = cache(&pool, w.lonely).await;

    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_args(&edited, Some(&agent), Some("undo test"), true)),
        &l.app,
        Some(&l.maint),
    );
    assert_eq!(r.code, Some(1), "{r}");
    assert!(r.says("could not be re-inserted"), "{r}");
    let reports = undo_reports(&dir, &edited);
    assert_eq!(
        reports.len(),
        1,
        "the report of an undo whose rows were committed is gone: {r}"
    );
    let out: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&reports[0]).unwrap()).unwrap();
    let failed = out["rows"]["failed"].as_array().expect("rows.failed");
    assert_eq!(failed.len(), 1, "{out}");
    assert_eq!(failed[0][0], broken.to_string(), "{out}");
    assert!(
        failed[0][1]
            .as_str()
            .is_some_and(|e| e.contains("mass_functions_frame_id_fkey")),
        "the report keeps the row's error: {out}"
    );
    assert_eq!(
        out["rows"]["restored"].as_array().map(Vec::len),
        Some(2),
        "{out}"
    );
    for id in &siblings {
        assert!(
            exists(&pool, *id).await,
            "{id}: a sibling row did not come back"
        );
    }
    assert!(!exists(&pool, broken).await);
    assert_eq!(
        out["caches_held_back"],
        serde_json::json!([w.lonely.to_string()]),
        "{out}"
    );
    assert_eq!(
        cache(&pool, w.lonely).await,
        lonely_cache,
        "a holder whose row did not come back had its cache restored"
    );
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'k10_retro.sweep_undone'",
    )
    .fetch_one(&pool)
    .await
    .expect("the undo's audit row (its rows were committed)");
    assert_eq!(
        details["rows_failed"],
        serde_json::json!([broken.to_string()]),
        "{details}"
    );
    l.drop(&pool).await;
}

/// A writing undo of `snap` with its report at `report`.
fn undo_to(snap: &Path, report: &Path, agent: &str, reason: &str) -> Vec<String> {
    let mut a = undo_args(snap, Some(agent), Some(reason), true);
    a.extend(["--report".to_string(), report.to_str().unwrap().to_string()]);
    a
}

fn read_report(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("the undo report")).expect("JSON")
}

fn id_list(v: &serde_json::Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .as_array()
        .unwrap_or_else(|| panic!("an array: {v}"))
        .iter()
        .map(|x| x.as_str().expect("an id").to_string())
        .collect();
    out.sort();
    out
}

/// Apply the world's sweep and return the snapshot's path and JSON.
async fn applied(dir: &TempDir, l: &Logins, agent: &str) -> (PathBuf, serde_json::Value) {
    let (k0, _) = measure(dir, "k0.json", l);
    let snap = dir.path("snap.json");
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "PREMISE: the apply: {r}");
    let snapshot: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&snap).expect("the snapshot")).unwrap();
    (snap, snapshot)
}

/// The id of the row the sweep deleted from `holder`.
fn deleted_row_of(snapshot: &serde_json::Value, holder: Uuid) -> Uuid {
    snapshot["deleted"]
        .as_array()
        .expect("deleted")
        .iter()
        .find(|d| d["holder_id"] == holder.to_string())
        .and_then(|d| d["id"].as_str())
        .unwrap_or_else(|| panic!("a deleted row of {holder}: {snapshot}"))
        .parse()
        .unwrap()
}

/// An undo whose rows came back but whose cache step failed is re-run: the
/// re-run re-inserts no row and restores only the caches. It writes its own
/// `k10_retro.sweep_undone` row (who, why, which apply, what it restored),
/// as the row-restoring undo does (backlog 4da0af53 (1)).
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_that_restores_only_caches_writes_an_audit_row(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let start = footprint(&pool).await;
    let (snap, snapshot) = applied(&dir, &l, &agent).await;
    let undone_rows =
        "SELECT count(*) FROM security_events WHERE event_type = 'k10_retro.sweep_undone'";

    // The first undo: every row comes back (and is audited with them), then
    // every cache write raises.
    install_fault(
        &pool,
        "k10r_fault_cache_restore",
        "BEFORE UPDATE",
        "claims",
        "IF NEW.belief IS DISTINCT FROM OLD.belief \
            OR NEW.plausibility IS DISTINCT FROM OLD.plausibility THEN \
         RAISE EXCEPTION 'k10r injected cache restore fault'; END IF; RETURN NEW;",
    )
    .await;
    let first = dir.path("undo-1.json");
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_to(&snap, &first, &agent, "k10r first undo")),
        &l.app,
        Some(&l.maint),
    );
    drop_fault(&pool, "k10r_fault_cache_restore", "claims").await;
    assert_eq!(r.code, Some(1), "PREMISE: the cache step fails: {r}");
    let out = read_report(&first);
    assert_eq!(
        out["rows"]["restored"].as_array().map(Vec::len),
        Some(3),
        "PREMISE: every row came back: {out}"
    );
    assert!(
        out["caches_error"]
            .as_str()
            .is_some_and(|e| e.contains("k10r injected cache restore fault")),
        "PREMISE: the cache step failed on the fault: {out}"
    );
    assert_eq!(
        count(&pool, undone_rows).await,
        1,
        "PREMISE: the rows' audit row"
    );

    // The re-run: no row to re-insert, every cache to restore.
    let second = dir.path("undo-2.json");
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_to(&snap, &second, &agent, "k10r caches-only undo")),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let out = read_report(&second);
    assert_eq!(
        out["rows"]["already_restored"].as_array().map(Vec::len),
        Some(3),
        "PREMISE: no row is re-inserted: {out}"
    );
    let holders = {
        let mut h = vec![
            w.refuted.to_string(),
            w.lonely.to_string(),
            w.private_holder.to_string(),
        ];
        h.sort();
        h
    };
    assert_eq!(
        id_list(&out["caches"]["restored"]),
        holders,
        "PREMISE: the caches are restored: {out}"
    );
    let (rows, caches, _) = footprint(&pool).await;
    assert_eq!((rows, caches), (start.0, start.1), "the undo is not exact");

    assert_eq!(
        count(&pool, undone_rows).await,
        2,
        "an undo that restored only caches wrote no audit row"
    );
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'k10_retro.sweep_undone' \
          AND details->>'reason' = 'k10r caches-only undo'",
    )
    .fetch_one(&pool)
    .await
    .expect("the caches-only undo's audit row");
    assert_eq!(details["acting_agent"], agent, "{details}");
    assert_eq!(details["undoes"], snapshot["audit_event_id"], "{details}");
    assert_eq!(details["caches_only"], true, "{details}");
    assert_eq!(
        id_list(&details["caches"]["restored"]),
        holders,
        "{details}"
    );
    assert_eq!(
        details["rows_already_restored"].as_array().map(Vec::len),
        Some(3),
        "{details}"
    );
    assert!(
        out["caches_audit_event_id"].is_string(),
        "the report names the audit row: {out}"
    );
    let agentless = count(
        &pool,
        "SELECT count(*) FROM security_events WHERE event_type = 'k10_retro.sweep_undone' \
          AND agent_id IS NULL",
    )
    .await;
    assert_eq!(agentless, 2, "both undo rows are agent-less");
    l.drop(&pool).await;
}

/// A holder whose ONLY binary-frame row the sweep deletes but which keeps a
/// row on another frame: measured `kept_other_frame`, swept, and its cache
/// left exactly as it was (the cached scalars are frame-agnostic, so the
/// other frame's value stands).
#[sqlx::test(migrations = "../../migrations")]
async fn a_holder_backed_on_another_frame_keeps_its_cache_through_the_sweep(pool: PgPool) {
    let w = world(&pool).await;
    let source = believed(&pool, w.agent, "k10r other-frame source", 0.9, 0.95).await;
    let holder = fixture::seed_public_claim(&pool, w.agent, "k10r other-frame holder").await;
    wire(&pool, &w.public, w.agent, source, holder, "refutes").await;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("k10r-other-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("another frame");
    MassFunctionRepository::store_with_perspective(
        &pool,
        holder,
        other,
        Some(w.agent),
        None,
        &serde_json::json!({"0": 0.3, "0,1": 0.7}),
        None,
        Some("k10r"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("a row on another frame");
    retire(&pool, source).await;
    let held = cache(&pool, holder).await;
    assert!(held.0.is_some(), "PREMISE: the holder holds a cache");

    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (k0, report) = measure(&dir, "k0.json", &l);
    assert_eq!(
        claim(&report, holder)["outcome"],
        "kept_other_frame",
        "PREMISE: {report}"
    );
    let planned = selected(&pool).await;
    assert_eq!(planned.len(), 4, "PREMISE: the world's 3 and the holder's");
    let swept: Uuid =
        sqlx::query_scalar("SELECT id FROM mass_functions WHERE claim_id = $1 AND id = ANY($2)")
            .bind(holder)
            .bind(&planned)
            .fetch_one(&pool)
            .await
            .expect("the holder's planned row");

    let snap = dir.path("snap.json");
    let r = run(
        SWEEP,
        &dir.0,
        &apply_args(&k0, &snap, &agent),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    assert!(!exists(&pool, swept).await, "the holder's row was swept");
    assert_eq!(
        cache(&pool, holder).await,
        held,
        "a holder backed on another frame lost its cache"
    );
    l.drop(&pool).await;
}

/// A holder deleted since the sweep: its row cannot come back (nothing to
/// hold it), lands in the undo's `missing` bucket, and the undo still exits
/// 0 with the other rows restored.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_reports_a_holder_deleted_since_the_sweep_as_missing(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (snap, snapshot) = applied(&dir, &l, &agent).await;
    let gone = deleted_row_of(&snapshot, w.lonely);
    sqlx::query("DELETE FROM claims WHERE id = $1")
        .bind(w.lonely)
        .execute(&pool)
        .await
        .expect("delete the holder since the sweep");

    let report = dir.path("undo.json");
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_to(&snap, &report, &agent, "k10r missing undo")),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let out = read_report(&report);
    assert_eq!(
        id_list(&out["rows"]["missing"]),
        vec![gone.to_string()],
        "{out}"
    );
    for bucket in ["failed", "superseded_since_sweep", "already_restored"] {
        assert_eq!(
            out["rows"][bucket].as_array().map(Vec::len),
            Some(0),
            "rows.{bucket}: {out}"
        );
    }
    assert_eq!(
        out["rows"]["restored"].as_array().map(Vec::len),
        Some(2),
        "{out}"
    );
    assert!(!exists(&pool, gone).await);
    assert_eq!(
        id_list(&out["caches_held_back"]),
        vec![w.lonely.to_string()],
        "{out}"
    );
    l.drop(&pool).await;
}

/// An edge retracted since the sweep: a retraction deletes the edge's BBAs, so
/// the undo leaves its row out, names it and holds its holder's cache back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_leaves_out_the_row_of_an_edge_retracted_since(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (snap, snapshot) = applied(&dir, &l, &agent).await;
    let row = deleted_row_of(&snapshot, w.lonely);
    let swept = cache(&pool, w.lonely).await;
    sqlx::query("UPDATE edges SET valid_to = now() WHERE target_id = $1")
        .bind(w.lonely)
        .execute(&pool)
        .await
        .expect("retract the edge since the sweep");

    let report = dir.path("undo.json");
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_to(&snap, &report, &agent, "k10r retracted undo")),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    assert!(
        !exists(&pool, row).await,
        "the retracted edge's row is back"
    );
    assert_eq!(cache(&pool, w.lonely).await, swept, "nor is its mass");
    let out = read_report(&report);
    assert_eq!(
        id_list(&out["rows"]["edge_retracted_since"]),
        vec![row.to_string()],
        "{out}"
    );
    assert_eq!(id_list(&out["rows"]["restored"]).len(), 2, "{out}");
    assert_eq!(
        id_list(&out["caches_held_back"]),
        vec![w.lonely.to_string()],
        "{out}"
    );
    l.drop(&pool).await;
}

/// A row written since the sweep under a deleted row's ID (another claim,
/// another key): the deleted row is not re-inserted, the undo reports it
/// `superseded_since_sweep`, and the newer row is untouched.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_leaves_a_different_row_holding_a_deleted_rows_id_alone(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let (snap, snapshot) = applied(&dir, &l, &agent).await;
    let taken = deleted_row_of(&snapshot, w.refuted);
    let elsewhere = fixture::seed_public_claim(&pool, w.agent, "k10r id taker").await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("k10r-taker-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("a frame");
    sqlx::query(
        "INSERT INTO mass_functions (id, claim_id, frame_id, masses) \
         VALUES ($1, $2, $3, '{\"0,1\": 1.0}'::jsonb)",
    )
    .bind(taken)
    .bind(elsewhere)
    .bind(frame)
    .execute(&pool)
    .await
    .expect("a different row under the deleted row's id");
    let image = |pool: PgPool| async move {
        sqlx::query_scalar::<_, String>(
            "SELECT to_jsonb(m.*)::text FROM mass_functions m WHERE id = $1",
        )
        .bind(taken)
        .fetch_one(&pool)
        .await
        .expect("the newer row")
    };
    let newer = image(pool.clone()).await;
    let refuted_cache = cache(&pool, w.refuted).await;

    let report = dir.path("undo.json");
    let r = run(
        SWEEP,
        &dir.0,
        &owned(&undo_to(&snap, &report, &agent, "k10r id-taken undo")),
        &l.app,
        Some(&l.maint),
    );
    assert!(r.ok(), "{r}");
    let out = read_report(&report);
    assert_eq!(
        id_list(&out["rows"]["superseded_since_sweep"]),
        vec![taken.to_string()],
        "{out}"
    );
    for bucket in ["failed", "missing", "already_restored"] {
        assert_eq!(
            out["rows"][bucket].as_array().map(Vec::len),
            Some(0),
            "rows.{bucket}: {out}"
        );
    }
    assert_eq!(
        image(pool.clone()).await,
        newer,
        "the row that took the id was changed"
    );
    assert_eq!(
        id_list(&out["caches_held_back"]),
        vec![w.refuted.to_string()],
        "{out}"
    );
    assert_eq!(cache(&pool, w.refuted).await, refuted_cache);
    l.drop(&pool).await;
}

/// The re-fold is COMPUTED: after the sweep, `refuted` (its retired refuter's
/// row gone, its supporter's left) holds exactly what `twin` holds, a claim
/// the same supporter backs over the same path and no sweep touches. The
/// main test's oracle is the measurement, which shares the fold with the
/// sweep; this one does not depend on the measurement at all.
#[sqlx::test(migrations = "../../migrations")]
async fn the_refold_equals_an_untouched_twin_backed_by_the_same_supporter(pool: PgPool) {
    let w = world(&pool).await;
    let l = Logins::new(&pool).await;
    let dir = TempDir::new();
    let agent = w.owner.to_string();
    let twin = cache(&pool, w.twin).await;
    let before = cache(&pool, w.refuted).await;
    assert!(
        twin.0.is_some() && twin.1.is_some() && twin.2.is_some(),
        "PREMISE: the twin holds a cache: {twin:?}"
    );
    assert!(
        !close(before.0, twin.0),
        "PREMISE: the refuter moves `refuted` away from the twin: {before:?} vs {twin:?}"
    );
    applied(&dir, &l, &agent).await;
    let (b, pl, p) = cache(&pool, w.refuted).await;
    assert!(
        close(b, twin.0) && close(pl, twin.1) && close(p, twin.2),
        "the re-fold ({b:?}, {pl:?}, {p:?}) is not the twin's {twin:?} (it was {before:?})"
    );
    assert_eq!(cache(&pool, w.twin).await, twin, "the twin moved");
    l.drop(&pool).await;
}
