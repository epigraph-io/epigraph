//! `epigraph-operator withdraw-claims` and `withdraw-claims-reverse` (backlog
//! 83f392fd, migration 395), driven through the real binary against a
//! `#[sqlx::test]` database migrated 001 -> head, on a real NOSUPERUSER
//! maintenance login.
//!
//! What is pinned:
//! * the dry run prints the plan (every skip named) and the BBA repair it
//!   would make, and writes nothing: no claim, BBA, cache, record, audit row
//!   or manifest;
//! * an apply retires exactly the current listed claims with no successor
//!   and no `supersedes` link, writes one `claim_withdrawals` row each (kind
//!   `withdrawal`, operator, reason, ruling, prior truth value, the run id),
//!   removes exactly the live BBA a withdrawn claim's edge froze onto a
//!   current claim, re-derives that holder (it ends equal to an untouched
//!   twin backed by the same supporter), keeps the retracted row, leaves a
//!   bystander alone, writes one `operator.claims_withdrawn` row and a
//!   manifest that names all of it;
//! * a wrong `--confirm-count`, an unregistered operator, an incomplete
//!   `--apply` and an existing manifest path are refused with nothing written
//!   and no manifest left behind;
//! * the reversal's dry run writes nothing; its apply revives the claim with
//!   its truth value, ends its record, re-inserts the BBA row bit-identical
//!   and puts the holder's cache back; a second reversal changes nothing; a
//!   claim superseded since the withdrawal is HELD (exit 3) with its row and
//!   its holder's cache left as the withdrawal left them;
//! * the manifest is owner-only (0600) whatever the umask;
//! * a holder the compare-and-set cannot put back although a row of its came
//!   back is re-derived from its live rows: one a held claim shares (two
//!   claims withdrawn onto it, one superseded since), and one whose cache was
//!   written since the withdrawal;
//! * a compound holder's cache is written by neither run (backlog 34ce3bac);
//! * a claim row another session holds does not stall the reversal: it is
//!   HELD (exit 3) after `--lock-timeout`.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/retracted_bba_fixture.rs"]
mod retracted;

use std::path::{Path, PathBuf};
use std::process::Command;

use epigraph_db::visibility::Viewer;
use epigraph_db::PgPool;
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, EdgeFactorOutcome};
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const NOTHING_ANSWERS: &str = "http://127.0.0.1:9";
const EVENT: &str = "operator.claims_withdrawn";
const EVENT_REVERSED: &str = "operator.claims_withdrawal_reversed";

// ── processes and logins ───────────────────────────────────────────────────

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("withdraw-claims-{}", Uuid::new_v4()));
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

/// A `LOGIN NOSUPERUSER NOBYPASSRLS` member of `epigraph_maintenance`, as
/// production provisions the operator's DSN.
async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let role = format!("wdr_maint_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' \
         IN ROLE epigraph_maintenance"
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

fn run(dsn: &str, args: &[&str]) -> Run {
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env(DSN_ENV, dsn)
        .env("EPIGRAPH_API", NOTHING_ANSWERS)
        .env("RUST_LOG", "warn")
        .args(args)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn ids_file(dir: &TempDir, ids: &[Uuid]) -> PathBuf {
    let p = dir.path("claims.txt");
    let mut text = String::from("# withdraw-claims test ids\n");
    for id in ids {
        text.push_str(&format!("{id}\n"));
    }
    std::fs::write(&p, text).expect("write the ids file");
    p
}

// ── the world ──────────────────────────────────────────────────────────────

struct World {
    _scoped: epigraph_db::ScopedPool,
    operator: Uuid,
    /// The claim to withdraw; it refutes `holder` and contradicts `kept_holder`.
    withdrawn: Uuid,
    /// Refuted by `withdrawn`, supported by `supporter`: re-folded.
    holder: Uuid,
    /// `withdrawn`'s edge-keyed row on `holder`: deleted, then restored.
    holder_row: Uuid,
    /// Its row from `withdrawn` was RETRACTED by its owner: kept.
    kept_row: Uuid,
    /// Supported by `supporter` alone, never touched: what `holder` re-folds to.
    twin: Uuid,
    /// Already retired, listed: skipped.
    retired: Uuid,
    /// Listed, no such claim: skipped.
    missing: Uuid,
    bystander: Uuid,
}

async fn believed(pool: &PgPool, agent: Uuid, tag: &str, bel: f64, pl: f64) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, tag).await;
    sqlx::query("UPDATE claims SET belief = $2, plausibility = $3, truth_value = $3 WHERE id = $1")
        .bind(id)
        .bind(bel)
        .bind(pl)
        .execute(pool)
        .await
        .expect("plant an interval");
    id
}

async fn wire(pool: &PgPool, viewer: &Viewer, agent: Uuid, s: Uuid, t: Uuid, rel: &str) -> Uuid {
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(s)
    .bind(t)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("insert edge");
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

async fn world(pool: &PgPool) -> World {
    let (scoped, _bypass) = fixture::bypass(pool).await;
    let public = fixture::public_viewer(pool).await;
    let (operator, _) = fixture::seed_human_operator(pool, "wdr-operator").await;
    let (agent, _) = fixture::seed_agent_with_group(pool, "wdr-author").await;

    let withdrawn = believed(pool, agent, "wdr telemetry line", 0.8, 0.9).await;
    let supporter = believed(pool, agent, "wdr supporter", 0.6, 0.7).await;
    let holder = fixture::seed_public_claim(pool, agent, "wdr holder").await;
    let refuting = wire(pool, &public, agent, withdrawn, holder, "refutes").await;
    wire(pool, &public, agent, supporter, holder, "supports").await;
    let holder_row = row_on(pool, refuting, holder).await;

    // A second holder, owned by a group with a live writer, whose row from
    // `withdrawn` that writer retracted: kept.
    let (owner, group) = fixture::seed_agent_with_group(pool, "wdr-owner").await;
    let kept_holder = owned_claim(pool, owner, group, "wdr kept holder").await;
    let kept_edge = wire(pool, &public, agent, withdrawn, kept_holder, "contradicts").await;
    let kept_row = row_on(pool, kept_edge, kept_holder).await;
    retracted::retract_through_definer(pool, kept_row).await;

    let twin = fixture::seed_public_claim(pool, agent, "wdr twin").await;
    wire(pool, &public, agent, supporter, twin, "supports").await;

    let retired = fixture::seed_public_claim(pool, agent, "wdr already retired").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(pool)
        .await
        .expect("retire");

    let s2 = believed(pool, agent, "wdr bystander supporter", 0.8, 0.9).await;
    let bystander = fixture::seed_public_claim(pool, agent, "wdr bystander").await;
    wire(pool, &public, agent, s2, bystander, "supports").await;

    World {
        _scoped: scoped,
        operator,
        withdrawn,
        holder,
        holder_row,
        kept_row,
        twin,
        retired,
        missing: Uuid::new_v4(),
        bystander,
    }
}

// ── reads ──────────────────────────────────────────────────────────────────

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// Everything a run could write: every BBA row, every claim's state and
/// cache, the withdrawal records and the audit table.
async fn footprint(pool: &PgPool) -> (String, String, i64, i64) {
    let rows: String = sqlx::query_scalar(
        "SELECT COALESCE(md5(string_agg(to_jsonb(m.*)::text, '|' ORDER BY m.id)), '') \
           FROM mass_functions m",
    )
    .fetch_one(pool)
    .await
    .expect("rows");
    let claims: String = sqlx::query_scalar(
        "SELECT COALESCE(md5(string_agg(concat_ws(',', id, is_current, truth_value, belief, \
                plausibility, pignistic_prob, mass_on_empty, mass_on_missing, belief_frame_id, \
                supersedes), '|' ORDER BY id)), '') FROM claims",
    )
    .fetch_one(pool)
    .await
    .expect("claims");
    let records = count(pool, "SELECT count(*) FROM claim_withdrawals").await;
    let events = count(pool, "SELECT count(*) FROM security_events").await;
    (rows, claims, records, events)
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

async fn row_image(pool: &PgPool, id: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT to_jsonb(m.*)::text FROM mass_functions m WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .expect("row image")
}

async fn claim_state(pool: &PgPool, id: Uuid) -> (bool, f64, bool, Option<Uuid>) {
    sqlx::query_as(
        "SELECT is_current, truth_value, embedding IS NULL AND embedding_3072 IS NULL, supersedes \
           FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("claim state")
}

async fn events(pool: &PgPool, event: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = $1 ORDER BY created_at",
    )
    .bind(event)
    .fetch_all(pool)
    .await
    .expect("events")
}

fn apply_args<'a>(file: &'a str, operator: &'a str, n: &'a str, manifest: &'a str) -> Vec<&'a str> {
    vec![
        "withdraw-claims",
        "--claims-file",
        file,
        "--operator",
        operator,
        "--apply",
        "--confirm-count",
        n,
        "--manifest-out",
        manifest,
        "--ruling",
        "fixture ruling",
        "--reason",
        "fixture reason",
        "--allow-mode-skew",
    ]
}

/// Apply a withdrawal of the world's listed claims; returns the manifest.
async fn applied(w: &World, dir: &TempDir, dsn: &str) -> (PathBuf, serde_json::Value) {
    let file = ids_file(dir, &[w.withdrawn, w.retired, w.missing]);
    let manifest = dir.path("withdraw-1.json");
    let op = w.operator.to_string();
    let r = run(
        dsn,
        &apply_args(file.to_str().unwrap(), &op, "1", manifest.to_str().unwrap()),
    );
    assert!(r.ok(), "the apply runs: {r}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).expect("the manifest"))
            .expect("JSON");
    (manifest, v)
}

fn reverse_args(manifest: &Path, operator: &str, apply: bool) -> Vec<String> {
    let mut args: Vec<String> = [
        "withdraw-claims-reverse",
        "--manifest",
        manifest.to_str().unwrap(),
        "--operator",
        operator,
        "--allow-mode-skew",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    if apply {
        args.extend(["--apply", "--reason", "fixture reversal"].map(String::from));
    }
    args
}

fn reverse(dsn: &str, manifest: &Path, operator: Uuid, apply: bool) -> Run {
    let args = reverse_args(manifest, &operator.to_string(), apply);
    run(dsn, &args.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Give `claim` a current successor (`supersedes = claim`).
async fn supersede(pool: &PgPool, claim: Uuid) {
    let agent: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("author");
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, is_current, \
                             supersedes) \
         VALUES ($1, 'wdr successor', sha256($1::text::bytea), $2, 0.5, true, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(agent)
    .bind(claim)
    .execute(pool)
    .await
    .expect("a successor");
}

// ── tests ──────────────────────────────────────────────────────────────────

/// The dry run (the default) prints the plan, every skip named, and the BBA
/// repair it would make, and writes nothing at all.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_names_the_plan_and_writes_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let file = ids_file(&dir, &[w.withdrawn, w.retired, w.missing]);
    let before = footprint(&pool).await;
    let r = run(
        &dsn,
        &[
            "withdraw-claims",
            "--claims-file",
            file.to_str().unwrap(),
            "--operator",
            &w.operator.to_string(),
        ],
    );
    assert!(r.ok(), "the dry run runs: {r}");
    assert!(
        r.stdout.contains(&format!("WITHDRAW\t{}", w.withdrawn)),
        "{r}"
    );
    assert!(
        r.stdout
            .contains(&format!("SKIP\t{}\talready_retired", w.retired)),
        "{r}"
    );
    assert!(
        r.stdout.contains(&format!("SKIP\t{}\tmissing", w.missing)),
        "{r}"
    );
    assert!(r.stdout.contains("PLAN\twithdraw=1\tskip=2"), "{r}");
    assert!(r.stdout.contains("BBAS\tremoved=1\tholders=1"), "{r}");
    assert!(r.says("DRY RUN"), "{r}");
    assert_eq!(
        footprint(&pool).await,
        before,
        "the dry run wrote something"
    );
    drop_login(&pool, &role).await;
}

/// The apply: the claim is retired with no successor and no lineage link,
/// recorded, made inert, audited, and the manifest names it all.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_withdraws_records_audits_and_makes_the_claim_inert(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let twin = cache(&pool, w.twin).await;
    let holder_before = cache(&pool, w.holder).await;
    let bystander = cache(&pool, w.bystander).await;
    let kept = row_image(&pool, w.kept_row).await;
    assert!(
        !close(holder_before.0, twin.0),
        "PREMISE: the refuter moves the holder away from the twin: {holder_before:?} vs {twin:?}"
    );
    assert!(kept.is_some(), "PREMISE: the retracted row exists");

    let (manifest, m) = applied(&w, &dir, &dsn).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&manifest)
            .expect("the manifest")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the manifest is owner-only: {mode:o}");
    }

    // The claim: retired, vectors nulled, no successor, no lineage link.
    let (current, truth, no_vectors, supersedes) = claim_state(&pool, w.withdrawn).await;
    assert!(
        !current && no_vectors && supersedes.is_none(),
        "retired, no link"
    );
    assert!(
        (truth - 0.05).abs() < 1e-12,
        "the deprecation sentinel: {truth}"
    );
    assert_eq!(
        count(
            &pool,
            &format!(
                "SELECT count(*) FROM claims WHERE supersedes = '{}'",
                w.withdrawn
            )
        )
        .await,
        0,
        "no successor"
    );
    // The skipped claims are untouched.
    assert!(!claim_state(&pool, w.retired).await.0);

    // The record.
    let run_id: Uuid = m["run_id"].as_str().unwrap().parse().unwrap();
    let (kind, rec_run, by, reason, ruling, prior): (String, Uuid, Uuid, String, String, f64) =
        sqlx::query_as(
            "SELECT retired_kind, run_id, retired_by, reason, ruling, prior_truth_value \
               FROM claim_withdrawals WHERE claim_id = $1 AND reverted_at IS NULL",
        )
        .bind(w.withdrawn)
        .fetch_one(&pool)
        .await
        .expect("the withdrawal record");
    assert_eq!(
        (kind.as_str(), rec_run, by, reason.as_str(), ruling.as_str()),
        (
            "withdrawal",
            run_id,
            w.operator,
            "fixture reason",
            "fixture ruling"
        )
    );
    assert!(
        (prior - 0.9).abs() < 1e-12,
        "the prior truth value: {prior}"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM claim_withdrawals").await,
        1
    );

    // Inert: its live row on the current holder is gone, the holder re-folds
    // to the twin; the retracted row and the bystander are untouched.
    assert!(
        row_image(&pool, w.holder_row).await.is_none(),
        "the live row is gone"
    );
    let (b, pl, p) = cache(&pool, w.holder).await;
    assert!(
        close(b, twin.0) && close(pl, twin.1) && close(p, twin.2),
        "the holder ({b:?}, {pl:?}, {p:?}) is not the twin's {twin:?}"
    );
    assert_eq!(
        row_image(&pool, w.kept_row).await,
        kept,
        "the retracted row is kept"
    );
    assert_eq!(
        cache(&pool, w.bystander).await,
        bystander,
        "the bystander moved"
    );

    // The audit row and the manifest.
    let ev = events(&pool, EVENT).await;
    assert_eq!(ev.len(), 1, "one audit row");
    assert_eq!(ev[0]["run_id"], m["run_id"]);
    assert_eq!(ev[0]["operator"], serde_json::json!(w.operator));
    assert_eq!(ev[0]["claims"], serde_json::json!([w.withdrawn]));
    assert_eq!(ev[0]["bbas_removed"], 1);
    assert_eq!(m["claims"][0]["claim_id"], serde_json::json!(w.withdrawn));
    assert_eq!(m["deleted_bbas"].as_array().unwrap().len(), 1);
    assert_eq!(m["deleted_bbas"][0]["id"], serde_json::json!(w.holder_row));
    assert_eq!(m["caches"][0]["claim_id"], serde_json::json!(w.holder));
    assert_eq!(m["skipped"].as_array().unwrap().len(), 2);
    drop_login(&pool, &role).await;
}

/// Every refusal writes nothing and leaves no manifest behind.
#[sqlx::test(migrations = "../../migrations")]
async fn refusals_write_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let file = ids_file(&dir, &[w.withdrawn, w.retired, w.missing]);
    let file = file.to_str().unwrap();
    let manifest = dir.path("m.json");
    let m = manifest.to_str().unwrap();
    let before = footprint(&pool).await;
    let op = w.operator.to_string();
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "wdr-stranger").await;
    let stranger = stranger.to_string();

    for (args, needle) in [
        (
            apply_args(file, &op, "2", m),
            "--confirm-count 2 is not the planned",
        ),
        (
            apply_args(file, &stranger, "1", m),
            "not a registered human operator",
        ),
        (
            vec![
                "withdraw-claims",
                "--claims-file",
                file,
                "--operator",
                &op,
                "--apply",
                "--confirm-count",
                "1",
                "--manifest-out",
                m,
                "--reason",
                "r",
            ],
            "--apply requires a non-empty --ruling",
        ),
    ] {
        let r = run(&dsn, &args);
        assert!(!r.ok() && r.says(needle), "{needle}: {r}");
        assert!(!manifest.exists(), "{needle}: a manifest was left behind");
        assert_eq!(
            footprint(&pool).await,
            before,
            "{needle}: something was written"
        );
    }

    // An existing manifest path is refused, and kept as it was.
    std::fs::write(&manifest, "keep me").expect("existing file");
    let r = run(&dsn, &apply_args(file, &op, "1", m));
    assert!(!r.ok() && r.says("must not exist"), "{r}");
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), "keep me");
    assert_eq!(footprint(&pool).await, before);
    drop_login(&pool, &role).await;
}

/// The reversal: its dry run writes nothing; its apply puts the claim, its
/// truth value, the BBA row (bit-identical) and the holder's cache back and
/// ends the record; a second reversal changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_puts_the_run_back_exactly(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let image = row_image(&pool, w.holder_row).await;
    let holder_before = cache(&pool, w.holder).await;
    let (manifest, m) = applied(&w, &dir, &dsn).await;

    // The jobs the seeds' inserts queued, so that the one below is the
    // reversal's (migration 480).
    sqlx::query("DELETE FROM jobs")
        .execute(&pool)
        .await
        .expect("clear jobs");
    let after_apply = footprint(&pool).await;
    let r = reverse(&dsn, &manifest, w.operator, false);
    assert!(r.ok() && r.says("DRY RUN"), "{r}");
    assert!(
        r.stdout.contains(&format!("REVIVED\t{}", w.withdrawn)),
        "{r}"
    );
    assert_eq!(
        footprint(&pool).await,
        after_apply,
        "the dry reversal wrote"
    );

    let r = reverse(&dsn, &manifest, w.operator, true);
    assert!(r.ok(), "the reversal runs: {r}");
    // `embed_backfill` fills `claims.embedding`; `reembed` fills
    // `embedding_3072` and would leave the claim out of recall.
    let advice = r
        .stdout
        .lines()
        .chain(r.stderr.lines())
        .find(|l| l.starts_with("REEMBED"))
        .unwrap_or_else(|| panic!("no REEMBED line: {r}"));
    assert_eq!(
        advice,
        "REEMBED: 1 revived claim(s) have no embedding (the withdrawal nulled it); an embedding \
         job is queued for each that is embeddable, and embed_backfill fills them at once."
    );
    let queued: Vec<Option<String>> =
        sqlx::query_scalar("SELECT payload #>> '{EmbeddingGeneration,claim_id}' FROM jobs")
            .fetch_all(&pool)
            .await
            .expect("queued jobs");
    assert_eq!(queued, [Some(w.withdrawn.to_string())]);
    let (current, truth, _, supersedes) = claim_state(&pool, w.withdrawn).await;
    assert!(current && supersedes.is_none(), "revived");
    assert!(
        (truth - 0.9).abs() < 1e-12,
        "the prior truth value is back: {truth}"
    );
    assert_eq!(
        row_image(&pool, w.holder_row).await,
        image,
        "the row, bit-identical"
    );
    assert_eq!(
        cache(&pool, w.holder).await,
        holder_before,
        "the holder's cache"
    );
    let (rev_by, live): (Option<Uuid>, i64) = sqlx::query_as(
        "SELECT reverted_by, (SELECT count(*) FROM claim_withdrawals WHERE reverted_at IS NULL) \
           FROM claim_withdrawals WHERE claim_id = $1",
    )
    .bind(w.withdrawn)
    .fetch_one(&pool)
    .await
    .expect("the record");
    assert_eq!((rev_by, live), (Some(w.operator), 0), "the record is ended");
    let ev = events(&pool, EVENT_REVERSED).await;
    assert_eq!(ev.len(), 1, "one reversal audit row");
    assert_eq!(ev[0]["run_id"], m["run_id"]);
    assert_eq!(ev[0]["revived"], serde_json::json!([w.withdrawn]));

    let settled = footprint(&pool).await;
    let r = reverse(&dsn, &manifest, w.operator, true);
    assert!(r.ok(), "a second reversal is a no-op, not an error: {r}");
    assert!(
        r.stdout
            .contains(&format!("HELD\t{}\tnot_withdrawn_by_run", w.withdrawn)),
        "{r}"
    );
    assert_eq!(footprint(&pool).await, settled, "the second reversal wrote");
    drop_login(&pool, &role).await;
}

async fn close_edge_of(pool: &PgPool, source: Uuid, target: Uuid) {
    let n =
        sqlx::query("UPDATE edges SET valid_to = now() WHERE source_id = $1 AND target_id = $2")
            .bind(source)
            .bind(target)
            .execute(pool)
            .await
            .expect("retract the edge")
            .rows_affected();
    assert_eq!(n, 1, "PREMISE: one edge");
}

/// An edge retracted AFTER the withdrawal: a retraction deletes the edge's
/// BBAs, so the reversal revives the claim, leaves that row out, says so, and
/// leaves its holder at the withdrawal's fold.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_leaves_out_the_row_of_an_edge_retracted_since(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let (manifest, _) = applied(&w, &dir, &dsn).await;
    let withdrawn = cache(&pool, w.holder).await;
    close_edge_of(&pool, w.withdrawn, w.holder).await;

    let r = reverse(&dsn, &manifest, w.operator, true);
    assert!(r.ok(), "{r}");
    assert!(claim_state(&pool, w.withdrawn).await.0, "it is revived");
    assert!(
        row_image(&pool, w.holder_row).await.is_none(),
        "the retracted edge's row is back: {r}"
    );
    assert_eq!(cache(&pool, w.holder).await, withdrawn, "nor is its mass");
    assert!(
        r.stdout.contains("BBAS\trestored=0") && r.stdout.contains("\tedge_retracted_since=1"),
        "{r}"
    );
    let ev = events(&pool, EVENT_REVERSED).await;
    assert_eq!(
        ev[0]["rows_edge_retracted_since"],
        serde_json::json!([w.holder_row])
    );
    drop_login(&pool, &role).await;
}

/// An edge that was already out of force when the claim was withdrawn: the
/// reversal puts back what the withdrawal took.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_restores_the_row_of_an_edge_retracted_before(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    close_edge_of(&pool, w.withdrawn, w.holder).await;
    let image = row_image(&pool, w.holder_row).await;
    let (manifest, _) = applied(&w, &dir, &dsn).await;
    assert!(
        row_image(&pool, w.holder_row).await.is_none(),
        "PREMISE: the withdrawal deletes it"
    );

    let r = reverse(&dsn, &manifest, w.operator, true);
    assert!(r.ok(), "{r}");
    assert_eq!(row_image(&pool, w.holder_row).await, image, "{r}");
    drop_login(&pool, &role).await;
}

/// A claim superseded since its withdrawal stays retired: the reversal holds
/// it (exit 3) and leaves its BBA row and its holder's cache as the
/// withdrawal left them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_holds_a_claim_superseded_since(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let (manifest, _) = applied(&w, &dir, &dsn).await;
    supersede(&pool, w.withdrawn).await;
    let holder = cache(&pool, w.holder).await;

    let r = reverse(&dsn, &manifest, w.operator, true);
    assert_eq!(r.code, Some(3), "held: {r}");
    assert!(
        r.stdout
            .contains(&format!("HELD\t{}\thas_successor", w.withdrawn)),
        "{r}"
    );
    assert!(!claim_state(&pool, w.withdrawn).await.0, "it stays retired");
    assert!(
        row_image(&pool, w.holder_row).await.is_none(),
        "its row stays gone"
    );
    assert_eq!(
        cache(&pool, w.holder).await,
        holder,
        "the holder's cache is left"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM claim_withdrawals WHERE reverted_at IS NULL"
        )
        .await,
        1,
        "its record stays live"
    );
    drop_login(&pool, &role).await;
}

/// Two claims withdrawn onto one holder, one of them superseded since: the
/// reversal revives the other and puts its row back, and the holder (not
/// every row of its is back, so no compare-and-set) is re-derived from its
/// live rows: it ends equal to a twin with exactly those inputs, not at the
/// withdrawal's fold.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_re_derives_a_holder_a_held_claim_shares(pool: PgPool) {
    let (_scoped, _bypass) = fixture::bypass(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "wdr-operator").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "wdr-author").await;
    let a = believed(&pool, agent, "wdr line a", 0.8, 0.9).await;
    let b = believed(&pool, agent, "wdr line b", 0.7, 0.8).await;
    let supporter = believed(&pool, agent, "wdr supporter", 0.6, 0.7).await;
    let holder = fixture::seed_public_claim(&pool, agent, "wdr shared holder").await;
    let a_edge = wire(&pool, &public, agent, a, holder, "refutes").await;
    wire(&pool, &public, agent, b, holder, "supports").await;
    wire(&pool, &public, agent, supporter, holder, "supports").await;
    let a_row = row_on(&pool, a_edge, holder).await;
    // What `holder` holds once `b` stays out: `supporter` and `a`.
    let twin = fixture::seed_public_claim(&pool, agent, "wdr twin").await;
    wire(&pool, &public, agent, supporter, twin, "supports").await;
    wire(&pool, &public, agent, a, twin, "refutes").await;
    let twin_before = cache(&pool, twin).await;

    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let file = ids_file(&dir, &[a, b]);
    let manifest = dir.path("withdraw-2.json");
    let op = operator.to_string();
    let r = run(
        &dsn,
        &apply_args(file.to_str().unwrap(), &op, "2", manifest.to_str().unwrap()),
    );
    assert!(r.ok() && r.says("BBAS\tremoved=3\tholders=2"), "{r}");
    let withdrawn = cache(&pool, holder).await;
    assert!(
        !close(withdrawn.0, twin_before.0),
        "PREMISE: `a` moves the holder: {withdrawn:?} vs {twin_before:?}"
    );
    supersede(&pool, b).await;

    let r = reverse(&dsn, &manifest, operator, true);
    assert_eq!(r.code, Some(3), "`b` is held: {r}");
    assert!(
        r.stdout.contains(&format!("HELD\t{b}\thas_successor"))
            && r.stdout.contains(&format!("REVIVED\t{a}")),
        "{r}"
    );
    assert!(
        r.stdout
            .contains("REPAIR\trecomputed=1\tunchanged=0\tfailed=0"),
        "{r}"
    );
    assert!(row_image(&pool, a_row).await.is_some(), "`a`'s row is back");
    let (bel, pl, p) = cache(&pool, holder).await;
    assert!(
        close(bel, twin_before.0) && close(pl, twin_before.1) && close(p, twin_before.2),
        "the holder ({bel:?}, {pl:?}, {p:?}) is not the twin's {twin_before:?} (the \
         withdrawal left {withdrawn:?})"
    );
    assert_eq!(
        cache(&pool, twin).await,
        twin_before,
        "the twin is put back"
    );
    let ev = events(&pool, EVENT_REVERSED).await;
    assert_eq!(ev[0]["holders_recomputed"], serde_json::json!([holder]));
    drop_login(&pool, &role).await;
}

/// A holder whose cache was written after the withdrawal gets its row back
/// and is re-derived from its live rows (the compare-and-set would leave the
/// later value, which does not fold the row): it ends where it began.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_re_derives_a_holder_written_since(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let holder_before = cache(&pool, w.holder).await;
    let (manifest, _) = applied(&w, &dir, &dsn).await;
    sqlx::query("UPDATE claims SET belief = 0.123 WHERE id = $1")
        .bind(w.holder)
        .execute(&pool)
        .await
        .expect("a later write");

    let r = reverse(&dsn, &manifest, w.operator, true);
    assert!(r.ok(), "{r}");
    assert!(r.stdout.contains("REPAIR\trecomputed=1"), "{r}");
    let (b, pl, p) = cache(&pool, w.holder).await;
    assert!(
        close(b, holder_before.0) && close(pl, holder_before.1) && close(p, holder_before.2),
        "the holder ({b:?}, {pl:?}, {p:?}) is not where it began {holder_before:?}"
    );
    drop_login(&pool, &role).await;
}

/// A COMPOUND holder (backlog 34ce3bac): its cache is its leaves', not a fold
/// of the rows a withdrawn claim's edge left on it. The withdrawal removes the
/// row and leaves the cache; a cache written since (a leaf moved) is what the
/// reversal keeps, where [`the_reversal_re_derives_a_holder_written_since`]
/// re-derives a plain holder.
#[sqlx::test(migrations = "../../migrations")]
async fn neither_the_withdrawal_nor_the_reversal_writes_a_compound_holders_cache(pool: PgPool) {
    let w = world(&pool).await;
    let atom = fixture::seed_public_claim(&pool, w.operator, "wdr atom").await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(w.holder)
    .bind(atom)
    .execute(&pool)
    .await
    .expect("make the holder a compound");
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let holder_before = cache(&pool, w.holder).await;
    let (manifest, _) = applied(&w, &dir, &dsn).await;
    assert!(
        row_image(&pool, w.holder_row).await.is_none(),
        "the withdrawn claim's row is still removed from the compound"
    );
    assert_eq!(
        cache(&pool, w.holder).await,
        holder_before,
        "the withdrawal wrote the compound's cache"
    );

    sqlx::query("UPDATE claims SET belief = 0.123 WHERE id = $1")
        .bind(w.holder)
        .execute(&pool)
        .await
        .expect("a later write of the compound's own");
    let since = cache(&pool, w.holder).await;
    let r = reverse(&dsn, &manifest, w.operator, true);
    assert!(r.ok(), "{r}");
    assert!(
        r.stdout.contains("REPAIR\trecomputed=0\tunchanged=1"),
        "{r}"
    );
    assert!(
        row_image(&pool, w.holder_row).await.is_some(),
        "the row is back"
    );
    assert_eq!(
        cache(&pool, w.holder).await,
        since,
        "the reversal wrote the compound's cache"
    );
    drop_login(&pool, &role).await;
}

/// A withdrawn claim's row held by another session: the reversal does not
/// wait on it past `--lock-timeout`; the claim is HELD (exit 3), not revived.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_does_not_wait_on_a_locked_claim(pool: PgPool) {
    let w = world(&pool).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let dir = TempDir::new();
    let (manifest, _) = applied(&w, &dir, &dsn).await;

    let mut lock = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(w.withdrawn)
        .execute(&mut *lock)
        .await
        .expect("hold the claim row");
    let mut args = reverse_args(&manifest, &w.operator.to_string(), true);
    args.extend(["--lock-timeout", "1s"].map(String::from));
    let mut child = Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env(DSN_ENV, &dsn)
        .env("EPIGRAPH_API", NOTHING_ANSWERS)
        .env("RUST_LOG", "warn")
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epigraph-operator");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    let out = child.wait_with_output().expect("the child's output");
    lock.rollback().await.expect("release the claim row");
    let r = Run {
        code: status.and_then(|s| s.code()),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    assert!(
        status.is_some(),
        "the reversal waited on the lock for 60 s: {r}"
    );
    assert_eq!(r.code, Some(3), "held: {r}");
    assert!(
        r.stdout.contains(&format!("HELD\t{}\tfailed", w.withdrawn)) && r.says("lock timeout"),
        "{r}"
    );
    assert!(!claim_state(&pool, w.withdrawn).await.0, "it stays retired");
    drop_login(&pool, &role).await;
}
