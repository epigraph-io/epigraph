//! `plan_label_dedup`, `apply_label_dedup` and `probe_label_dedup`.
//!
//! Every fixture is neutral: a synthetic `tracked-item` family, synthetic
//! organisations and `ACME-` ids. Every refusal asserts its specific code and
//! carries a positive control (the same call without the refused condition
//! succeeds, and for apply, writes), so a tool that refuses everything cannot
//! pass.
//!
//! Two server shapes:
//!
//! * the superuser-backed test server, for the HTTP ownership gates and the
//!   profile loader;
//! * an APPLICATION-ROLE server (both of its pools downgraded to
//!   `epigraph_app`), so row security decides what the plan reads and what
//!   apply may write. That is the only shape in which a plan reading on the
//!   unstamped pool would lose the caller's own group-private rows, and in
//!   which a write into a group the caller cannot write is refused by the
//!   database rather than by an application gate.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_engine::label_dedup::{profile_hash, AppliedLabelChange};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::label_dedup::{
    apply_label_dedup, label_dedup_index_view, plan_label_dedup, probe_label_dedup,
    revert_label_dedup, LabelDedupConfig,
};
use epigraph_mcp::types::{
    ApplyLabelDedupParams, LabelDedupCandidateParam, LabelDedupIndexViewParams,
    PlanLabelDedupParams, ProbeLabelDedupParams, RevertLabelDedupParams,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

// ── Fixtures ────────────────────────────────────────────────────────────────

const FAMILY: &str = "tracked-item";
const RUN_TAG: &str = "item-dedup-2026-10-15";
const AS_OF: &str = "2026-10-15";

fn profile_value() -> Value {
    json!({
        "schema": "label-dedup-profile/v2",
        "family_label": FAMILY,
        "family_kind": "index",
        "closed_label": "resolved",
        "retired_labels": ["tracked-item-duplicate"],
        "hygiene_write": {"add": ["{run_tag}"], "remove": ["{family}"]},
        "fields": {
            "entity": {"pipe_position": 1},
            "deadline": {"keys": ["due:"]}
        },
        "ids": {
            "reject": ["iso_date", "us_date", "bare_year", "year_range", "fiscal_year",
                       "clock_time", "money", "percent"],
            "carry_label_prefix": "also-id:"
        },
        "merge": {
            "survivor_add": ["{run_tag}"],
            "carry_ids": true
        },
        "closeout": {"date_field": "deadline", "add": ["resolved", "closed-past-due", "{run_tag}"]}
    })
}

fn profile_bytes() -> Vec<u8> {
    serde_json::to_vec(&profile_value()).expect("profile json")
}

/// The same profile, spelled with different whitespace: the same rules,
/// different bytes, a different hash.
fn profile_bytes_respaced() -> Vec<u8> {
    serde_json::to_vec_pretty(&profile_value()).expect("profile json")
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

/// A fresh directory under the system temp dir, holding `profile.json`.
fn profile_root(bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("label-dedup-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("profile root");
    std::fs::write(dir.join("profile.json"), bytes).expect("write profile");
    dir
}

/// The server settings every arm runs with: the fixture family is the one
/// index family the operator allowlisted.
fn config(root: Option<&Path>, pin: Option<&str>, cap: usize) -> LabelDedupConfig {
    config_allowing(root, pin, cap, &[FAMILY])
}

fn config_allowing(
    root: Option<&Path>,
    pin: Option<&str>,
    cap: usize,
    index_families: &[&str],
) -> LabelDedupConfig {
    LabelDedupConfig {
        profile_root: root.map(Path::to_path_buf),
        profile_pin: pin.map(str::to_string),
        max_claims_cap: cap,
        index_families: index_families.iter().map(|f| (*f).to_string()).collect(),
    }
}

fn plan_params_path(path: &str, hash: &str, sections: &[&str]) -> PlanLabelDedupParams {
    PlanLabelDedupParams {
        profile_path: Some(path.to_string()),
        profile_json: None,
        profile_claim_id: None,
        profile_hash: hash.to_string(),
        run_tag: RUN_TAG.to_string(),
        as_of: Some(AS_OF.to_string()),
        sections: s(sections),
        max_claims: None,
    }
}

fn plan_params_json(bytes: &[u8], sections: &[&str]) -> PlanLabelDedupParams {
    PlanLabelDedupParams {
        profile_path: None,
        profile_json: Some(String::from_utf8(bytes.to_vec()).expect("utf8")),
        profile_claim_id: None,
        profile_hash: profile_hash(bytes),
        run_tag: RUN_TAG.to_string(),
        as_of: Some(AS_OF.to_string()),
        sections: s(sections),
        max_claims: None,
    }
}

fn apply_params(p: &PlanLabelDedupParams, plan_hash: &str) -> ApplyLabelDedupParams {
    ApplyLabelDedupParams {
        profile_path: p.profile_path.clone(),
        profile_json: p.profile_json.clone(),
        profile_claim_id: p.profile_claim_id.clone(),
        profile_hash: p.profile_hash.clone(),
        run_tag: p.run_tag.clone(),
        as_of: p.as_of.clone(),
        sections: p.sections.clone(),
        max_claims: p.max_claims,
        plan_hash: plan_hash.to_string(),
    }
}

const DEDUP: &[&str] = &["hygiene", "dedup"];
const ALL: &[&str] = &["hygiene", "dedup", "closeout"];

/// Insert a claim with explicit author, owner group, visibility, labels and
/// creation time, on the superuser pool.
async fn seed(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    visibility: &str,
    content: &str,
    labels: &[&str],
    created: &str,
) -> Uuid {
    seed_id(
        pool,
        Uuid::new_v4(),
        agent,
        group,
        visibility,
        content,
        labels,
        created,
    )
    .await
}

/// [`seed`] under a chosen id (for an arm that needs one member's mark to
/// come before another's: a unit marks its losers in id order).
#[allow(clippy::too_many_arguments)]
async fn seed_id(
    pool: &PgPool,
    id: Uuid,
    agent: Uuid,
    group: Uuid,
    visibility: &str,
    content: &str,
    labels: &[&str],
    created: &str,
) -> Uuid {
    let hash: Vec<u8> = blake3::hash(format!("{id}{content}").as_bytes())
        .as_bytes()
        .to_vec();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             labels, visibility, owner_group_id, created_at) \
         VALUES ($1, $2, $3, 0.6, $4, true, $5, $6, $7, $8::timestamptz)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(s(labels))
    .bind(visibility)
    .bind(group)
    .bind(created)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn labels_of(pool: &PgPool, id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT COALESCE(labels, ARRAY[]::text[]) FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("labels")
}

/// What an apply can change on a claim: its labels, and (a mark) whether it
/// is current and which claim it supersedes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimState {
    labels: Vec<String>,
    is_current: bool,
    supersedes: Option<Uuid>,
}

async fn snapshot(pool: &PgPool, ids: &[Uuid]) -> BTreeMap<Uuid, ClaimState> {
    let mut out = BTreeMap::new();
    for id in ids {
        let (labels, is_current, supersedes): (Vec<String>, bool, Option<Uuid>) = sqlx::query_as(
            "SELECT COALESCE(labels, ARRAY[]::text[]), is_current, supersedes \
               FROM claims WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("claim state");
        out.insert(
            *id,
            ClaimState {
                labels,
                is_current,
                supersedes,
            },
        );
    }
    out
}

/// Whether `dup` is marked a duplicate of `canonical`: retired, superseding
/// it, with exactly one in-force dedup identity edge, and that edge to it.
async fn is_marked_onto(pool: &PgPool, dup: Uuid, canonical: Uuid) -> bool {
    let (is_current, supersedes): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(pool)
            .await
            .expect("claim");
    let to_canonical: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'same_as' AND valid_to IS NULL AND properties ? 'dedup'",
    )
    .bind(dup)
    .bind(canonical)
    .fetch_one(pool)
    .await
    .expect("identity edge");
    !is_current
        && supersedes == Some(canonical)
        && to_canonical == 1
        && identity_edges(pool, dup).await == 1
}

/// The in-force dedup identity edges (`same_as` carrying `properties.dedup`)
/// out of `dup`.
async fn identity_edges(pool: &PgPool, dup: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'same_as' \
            AND valid_to IS NULL AND properties ? 'dedup'",
    )
    .bind(dup)
    .fetch_one(pool)
    .await
    .expect("identity edges")
}

fn code(e: &McpError) -> String {
    e.data
        .as_ref()
        .and_then(|d| d.get("code"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

async fn plan_ok(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    p: PlanLabelDedupParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Value {
    first_text(
        &plan_label_dedup(server, viewer, p, auth)
            .await
            .expect("plan"),
    )
}

async fn apply_ok(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    p: ApplyLabelDedupParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Value {
    first_text(
        &apply_label_dedup(server, viewer, p, auth)
            .await
            .expect("apply"),
    )
}

fn plan_hash(plan: &Value) -> String {
    plan["plan_hash"].as_str().expect("plan_hash").to_string()
}

fn unit_writes(plan: &Value) -> Vec<Value> {
    plan["write_units"].as_array().expect("write_units").clone()
}

/// The plan's per-unit prediction for `unit`.
fn unit_check<'a>(plan: &'a Value, unit: &str) -> &'a Value {
    plan["unit_check"]
        .as_array()
        .and_then(|a| a.iter().find(|u| u["unit"] == unit))
        .unwrap_or_else(|| panic!("no unit_check for {unit}: {plan}"))
}

/// Whether `unit_check` names `id` as a member the write identity does not own.
fn names_foreign_member(check: &Value, id: Uuid) -> bool {
    check["members"].as_array().is_some_and(|ms| {
        ms.iter()
            .any(|m| m["claim_id"] == id.to_string() && m["owned"] == false)
    })
}

/// The plan's predicted authority for the mark of `dup` in `check`.
fn mark_check(check: &Value, dup: Uuid) -> &Value {
    check["marks"]
        .as_array()
        .and_then(|ms| ms.iter().find(|m| m["dup"] == dup.to_string()))
        .unwrap_or_else(|| panic!("no mark of {dup} in {check}"))
}

/// The duplicates `unit` of the plan marks, in the order apply performs them.
fn unit_marks(plan: &Value, unit: &str) -> Vec<Value> {
    unit_writes(plan)
        .into_iter()
        .find(|u| u["unit"] == unit)
        .and_then(|u| u["marks"].as_array().cloned())
        .unwrap_or_default()
}

/// Whether the apply lists `unit` for a human to review.
fn in_review(apply: &Value, unit: &str) -> bool {
    apply["review"]
        .as_array()
        .is_some_and(|r| r.iter().any(|u| u["unit"] == unit))
}

fn result_for<'a>(apply: &'a Value, unit: &str) -> &'a Value {
    apply["results"]
        .as_array()
        .expect("results")
        .iter()
        .find(|r| r["unit"] == unit)
        .unwrap_or_else(|| panic!("no result for {unit}: {apply}"))
}

/// An application-role server: both pools downgraded, so row security
/// decides every read and write. Returns the server, its agent, the agent's
/// personal group and its viewer.
async fn app_role_server(
    pool: &PgPool,
    cfg: LabelDedupConfig,
) -> (EpiGraphMcpFull, Uuid, Uuid, Viewer) {
    app_role_server_with_signer(pool, cfg, Signer::Declared).await
}

/// Which signer the stdio server runs under.
#[derive(Debug, Clone, Copy)]
enum Signer {
    /// A fixed key: ownership is decided against the server's own agent.
    Declared,
    /// `main::select_signer`'s no-key rung: another agent's claim takes the
    /// `UndeclaredSigner` arm of the ownership check.
    Generated,
}

async fn app_role_server_with_signer(
    pool: &PgPool,
    cfg: LabelDedupConfig,
    signer: Signer,
) -> (EpiGraphMcpFull, Uuid, Uuid, Viewer) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = match signer {
        Signer::Declared => build_scoped_test_server(plain, scoped),
        Signer::Generated => build_scoped_test_server_generated_signer(plain, scoped),
    }
    .with_label_dedup_config(cfg);
    let agent = server.server_agent_id().await.expect("server agent");
    let group = personal_group_of(pool, agent).await;
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    (server, agent, group, viewer)
}

/// [`app_role_server`] whose administrative connection runs as
/// `epigraph_maintenance` (not a superuser), as a production server's does:
/// a mark's cascade runs (and records what an un-mark reverses) instead of
/// being deferred, and an un-mark can run at all. The same server agent as
/// [`app_role_server`] (the same fixed key).
async fn app_role_server_with_maintenance(
    pool: &PgPool,
    cfg: LabelDedupConfig,
) -> (EpiGraphMcpFull, Uuid, Uuid, Viewer) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool")
            .with_maintenance_pool(fixture::downgraded_pool(pool, "epigraph_maintenance").await);
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped).with_label_dedup_config(cfg);
    let agent = server.server_agent_id().await.expect("server agent");
    let group = personal_group_of(pool, agent).await;
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    (server, agent, group, viewer)
}

async fn superuser_server(pool: &PgPool, cfg: LabelDedupConfig) -> EpiGraphMcpFull {
    build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await)
        .with_label_dedup_config(cfg)
}

// Content in the pipe layout the profile parses: title | entity | due | ref.
const PUMP_A: &str =
    "Pump station rehab | Acme Water Authority | due: 2026-11-20 | ref ACME-123456";
const PUMP_B: &str =
    "Pump station rehabilitation | Acme Water Authority | due: 2026-12-05 | ref ACME-123456 ACME-777001";
const PUMP_C: &str =
    "Pump station rehab works | Acme Water Authority | due: 2026-11-20 | ref ACME-123456";
const FENCE: &str =
    "Yard fence replacement | Acme Parks Office | due: 2026-09-01 | ref ACME-555001";
const GATE: &str = "Gate motor swap | Acme Parks Office | due: 2026-09-03 | ref ACME-555002";
const ROOF: &str = "Library roof survey | Acme Library Board | due: 2026-12-20 | ref ACME-888001";
const ROOF_B: &str =
    "Library roof survey works | Acme Library Board | due: 2026-12-20 | ref ACME-888001";
/// PUMP_A's item under a different strong id: it joins PUMP_A only through a
/// revision label (the label overrides the strong-id veto).
const PUMP_REVISED: &str =
    "Pump station rehab | Acme Water Authority | due: 2026-11-20 | ref ACME-424242";

// ── Profile loading ─────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn stdio_plans_from_a_path_profile_and_refuses_inline_json(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let server = superuser_server(&pool, config(Some(&root), None, 5000)).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("viewer");

    let plan = plan_ok(
        &server,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes), DEDUP),
        None,
    )
    .await;
    assert_eq!(
        plan["profile_hash"],
        profile_hash(&bytes),
        "control: the path profile loads"
    );
    assert!(
        plan["plan_hash"].as_str().is_some_and(|h| h.len() == 64),
        "{plan}"
    );
    // The absolute spelling under the root is the same file.
    let abs = root.join("profile.json");
    plan_ok(
        &server,
        &viewer,
        plan_params_path(abs.to_str().expect("utf8"), &profile_hash(&bytes), DEDUP),
        None,
    )
    .await;

    let err = plan_label_dedup(&server, &viewer, plan_params_json(&bytes, DEDUP), None)
        .await
        .expect_err("stdio refuses inline profile json");
    assert_eq!(code(&err), "PROFILE_JSON_REFUSED", "{err:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_profile_hash_must_equal_the_bytes_and_the_pin(pool: PgPool) {
    let bytes = profile_bytes();
    let other = profile_bytes_respaced();
    let root = profile_root(&bytes);
    std::fs::write(root.join("other.json"), &other).expect("second profile");
    let pinned = superuser_server(
        &pool,
        config(Some(&root), Some(&profile_hash(&bytes)), 5000),
    )
    .await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&pinned, None)
        .await
        .expect("viewer");

    // Control: the pinned profile, its own hash (upper-cased: the pin is
    // compared canonically).
    plan_ok(
        &pinned,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes).to_uppercase(), DEDUP),
        None,
    )
    .await;

    // A different profile, correctly hashed, is still not the pin.
    let err = plan_label_dedup(
        &pinned,
        &viewer,
        plan_params_path("other.json", &profile_hash(&other), DEDUP),
        None,
    )
    .await
    .expect_err("a hash other than the pin");
    assert_eq!(code(&err), "PROFILE_HASH_MISMATCH", "{err:?}");

    // Without a pin, the other profile loads under its own hash...
    let unpinned = superuser_server(&pool, config(Some(&root), None, 5000)).await;
    plan_ok(
        &unpinned,
        &viewer,
        plan_params_path("other.json", &profile_hash(&other), DEDUP),
        None,
    )
    .await;
    // ...but never under a hash its bytes do not have.
    let err = plan_label_dedup(
        &unpinned,
        &viewer,
        plan_params_path("other.json", &profile_hash(&bytes), DEDUP),
        None,
    )
    .await
    .expect_err("bytes that do not hash to the argument");
    assert_eq!(code(&err), "PROFILE_HASH_MISMATCH", "{err:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn profile_path_is_refused_without_a_root_outside_it_through_a_symlink_or_off_a_regular_file(
    pool: PgPool,
) {
    let bytes = profile_bytes();
    let hash = profile_hash(&bytes);
    let root = profile_root(&bytes);
    let outside = profile_root(&bytes); // a sibling directory, same bytes
    std::os::unix::fs::symlink(root.join("profile.json"), root.join("link.json")).expect("symlink");
    std::fs::create_dir_all(root.join("real-dir")).expect("dir");
    std::fs::write(root.join("real-dir").join("p.json"), &bytes).expect("nested profile");
    std::os::unix::fs::symlink(root.join("real-dir"), root.join("dir-link")).expect("dir symlink");

    let server = superuser_server(&pool, config(Some(&root), None, 5000)).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("viewer");

    // Controls: the plain file and the nested file load.
    plan_ok(
        &server,
        &viewer,
        plan_params_path("profile.json", &hash, DEDUP),
        None,
    )
    .await;
    plan_ok(
        &server,
        &viewer,
        plan_params_path("real-dir/p.json", &hash, DEDUP),
        None,
    )
    .await;

    // A FIFO must be refused, not opened (an open would block forever).
    let fifo = root.join("pipe.json");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|st| st.success()),
        "mkfifo must work on the test host: the FIFO case is not optional"
    );

    // Every case runs and every mismatch is collected before asserting, so one
    // weakened check shows up as its own named case, never hidden behind the
    // first failure.
    let outside_abs = outside.join("profile.json");
    let cases: Vec<(String, &str)> = vec![
        (
            "../".to_string() + outside.file_name().unwrap().to_str().unwrap() + "/profile.json",
            "dot-dot",
        ),
        (
            outside_abs.to_str().unwrap().to_string(),
            "absolute outside",
        ),
        ("link.json".to_string(), "symlinked file"),
        ("dir-link/p.json".to_string(), "symlinked directory"),
        ("real-dir".to_string(), "a directory"),
        ("pipe.json".to_string(), "a FIFO"),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (path, why) in cases {
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            plan_label_dedup(
                &server,
                &viewer,
                plan_params_path(&path, &hash, DEDUP),
                None,
            ),
        )
        .await;
        match res {
            Err(_) => failures.push(format!("{why}: the call hung")),
            Ok(Ok(_)) => failures.push(format!("{why}: loaded")),
            Ok(Err(e)) if code(&e) != "PROFILE_PATH_REFUSED" => {
                failures.push(format!("{why}: {} ({})", code(&e), e.message));
            }
            Ok(Err(_)) => {}
        }
    }

    // No root configured: path mode is off.
    let rootless = superuser_server(&pool, config(None, None, 5000)).await;
    match plan_label_dedup(
        &rootless,
        &viewer,
        plan_params_path("profile.json", &hash, DEDUP),
        None,
    )
    .await
    {
        Ok(_) => failures.push("no root: loaded".to_string()),
        Err(e) if code(&e) != "PROFILE_PATH_REFUSED" => {
            failures.push(format!("no root: {} ({})", code(&e), e.message));
        }
        Err(_) => {}
    }
    assert!(failures.is_empty(), "refusals not taken: {failures:#?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_profile_reads_as_not_found(pool: PgPool) {
    use std::os::unix::fs::PermissionsExt;
    let bytes = profile_bytes();
    let hash = profile_hash(&bytes);
    let root = profile_root(&bytes);
    std::fs::write(root.join("locked.json"), &bytes).expect("locked profile");
    let server = superuser_server(&pool, config(Some(&root), None, 5000)).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("viewer");

    // Control: readable, it loads.
    plan_ok(
        &server,
        &viewer,
        plan_params_path("locked.json", &hash, DEDUP),
        None,
    )
    .await;

    let missing = plan_label_dedup(
        &server,
        &viewer,
        plan_params_path("absent.json", &hash, DEDUP),
        None,
    )
    .await
    .expect_err("missing");
    assert_eq!(code(&missing), "PROFILE_NOT_FOUND", "{missing:?}");

    std::fs::set_permissions(
        root.join("locked.json"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("chmod 000");
    if std::fs::read(root.join("locked.json")).is_ok() {
        // A process that reads a mode-000 file (root) cannot construct the
        // unreadable case; the missing-file half above still ran.
        eprintln!("skipping the unreadable half: this process can read a mode-000 file");
        return;
    }
    let locked = plan_label_dedup(
        &server,
        &viewer,
        plan_params_path("locked.json", &hash, DEDUP),
        None,
    )
    .await
    .expect_err("unreadable");
    assert_eq!(code(&locked), "PROFILE_NOT_FOUND", "{locked:?}");
    assert_eq!(
        locked.message.replace("locked.json", "X"),
        missing.message.replace("absent.json", "X"),
        "an unreadable profile is indistinguishable from a missing one"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn http_refuses_profile_path_and_reads_inline_json(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let server = superuser_server(&pool, config(Some(&root), None, 5000)).await;
    let (_caller, auth, viewer) = seed_caller(&pool, &["claims:read"]).await;

    let plan = plan_ok(
        &server,
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await;
    assert_eq!(
        plan["profile_hash"],
        profile_hash(&bytes),
        "control: inline json over HTTP"
    );

    let err = plan_label_dedup(
        &server,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes), DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("HTTP refuses path mode, even with a root configured");
    assert_eq!(code(&err), "PROFILE_PATH_REFUSED", "{err:?}");

    // Inline bytes are checked against profile_hash too: the hash of other
    // bytes is refused, the control above used the matching one.
    let mut p = plan_params_json(&bytes, DEDUP);
    p.profile_hash = profile_hash(&profile_bytes_respaced());
    let err = plan_label_dedup(&server, &viewer, p, Some(&auth))
        .await
        .expect_err("inline bytes that do not hash to profile_hash");
    assert_eq!(code(&err), "PROFILE_HASH_MISMATCH", "{err:?}");
}

/// [`plan_params_json`]'s call, reading the profile from the stored claim `id`.
fn plan_params_claim(id: &str, hash: &str, sections: &[&str]) -> PlanLabelDedupParams {
    PlanLabelDedupParams {
        profile_path: None,
        profile_json: None,
        profile_claim_id: Some(id.to_string()),
        profile_hash: hash.to_string(),
        run_tag: RUN_TAG.to_string(),
        as_of: Some(AS_OF.to_string()),
        sections: s(sections),
        max_claims: None,
    }
}

/// Store `bytes` as a claim through `submit_claim` itself (the server's own
/// identity, public), so the stored content is exactly what the real write
/// path keeps. Returns the claim id.
async fn store_profile_claim(server: &EpiGraphMcpFull, pool: &PgPool, bytes: &[u8]) -> String {
    let viewer = fixture::public_viewer(pool).await;
    let out = first_text(
        &epigraph_mcp::tools::claims::submit_claim(
            server,
            &viewer,
            epigraph_mcp::types::SubmitClaimParams {
                content: String::from_utf8(bytes.to_vec()).expect("utf8"),
                methodology: "direct_observation".into(),
                evidence_data: "label-dedup profile fixture".into(),
                evidence_type: "logical".into(),
                confidence: 0.8,
                source_url: None,
                reasoning: None,
                labels: s(&["label-dedup-profile"]),
                // As the docs advise: never answered with a near-identical
                // existing claim in place of these bytes.
                novelty_threshold: Some(0.0),
                visibility: Some("public".to_string()),
                group_id: None,
                dataset: None,
            },
            None,
        )
        .await
        .expect("store the profile claim"),
    );
    out["claim_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no claim_id: {out}"))
        .to_string()
}

/// Over HTTP, `profile_claim_id` loads the profile stored in a claim the
/// caller can read, stored through `submit_claim` (backlog 2f1671b1): the
/// same bytes give the same profile hash and the same plan hash as inline
/// `profile_json`, and the plan records the claim it came from. The claim's
/// bytes are pinned by `profile_hash` like every other source; a malformed
/// id, two sources, a missing claim and another group's private claim are
/// each refused with their own code, and missing and unreadable read alike.
#[sqlx::test(migrations = "../../migrations")]
async fn http_reads_a_profile_stored_as_a_claim_pinned_by_its_hash(pool: PgPool) {
    let bytes = profile_bytes();
    let hash = profile_hash(&bytes);
    let server = superuser_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let stored = store_profile_claim(&server, &pool, &bytes).await;
    for (content, created) in [
        (PUMP_A, "2026-10-01T00:00:00Z"),
        (PUMP_C, "2026-09-01T00:00:00Z"),
    ] {
        seed(
            &pool,
            caller,
            caller_group,
            "public",
            content,
            &[FAMILY],
            created,
        )
        .await;
    }

    let inline = plan_ok(
        &server,
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await;
    let p = plan_params_claim(&stored, &hash, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    assert_eq!(plan["profile_hash"], hash, "{plan}");
    assert_eq!(
        plan["plan_hash"], inline["plan_hash"],
        "the stored bytes plan exactly as the same bytes inline: {plan}"
    );
    assert_eq!(
        plan["profile_source"],
        json!({"kind": "claim", "claim_id": stored}),
        "{plan}"
    );
    assert_eq!(
        inline["profile_source"],
        json!({"kind": "inline"}),
        "{inline}"
    );
    assert_eq!(plan["clusters"].as_array().map(Vec::len), Some(1), "{plan}");

    // Apply re-reads the claim and writes, recording the same source.
    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(out["status"], "applied", "{out}");
    assert_eq!(out["counts"]["marks"], 1, "{out}");
    assert_eq!(out["profile_source"], plan["profile_source"], "{out}");

    // Probe takes the same source.
    let probe = first_text(
        &probe_label_dedup(
            &server,
            &viewer,
            ProbeLabelDedupParams {
                profile_path: None,
                profile_json: None,
                profile_claim_id: Some(stored.clone()),
                profile_hash: hash.clone(),
                candidates: vec![LabelDedupCandidateParam {
                    key: "same".into(),
                    content: PUMP_B.into(),
                    labels: s(&[FAMILY]),
                }],
                include_closed_signals: false,
                max_claims: None,
            },
            Some(&auth),
        )
        .await
        .expect("probe from a stored profile"),
    );
    assert_eq!(probe["verdicts"][0]["verdict"], "match", "{probe}");

    // The stored bytes are checked against profile_hash.
    let err = plan_label_dedup(
        &server,
        &viewer,
        plan_params_claim(&stored, &profile_hash(&profile_bytes_respaced()), DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("a stored profile that does not hash to profile_hash");
    assert_eq!(code(&err), "PROFILE_HASH_MISMATCH", "{err:?}");

    // Exactly one source.
    let mut both = plan_params_json(&bytes, DEDUP);
    both.profile_claim_id = Some(stored.clone());
    let err = plan_label_dedup(&server, &viewer, both, Some(&auth))
        .await
        .expect_err("two sources");
    assert_eq!(code(&err), "PROFILE_SOURCE_REQUIRED", "{err:?}");

    let err = plan_label_dedup(
        &server,
        &viewer,
        plan_params_claim("not-a-uuid", &hash, DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("a malformed claim id");
    assert_eq!(code(&err), "INVALID_ARGUMENT", "{err:?}");

    // The caller's OWN group-private claim with the same bytes loads: it is
    // read with the caller's viewer, not a public-only one and not the
    // server's own identity (neither can see the caller's personal group).
    let own_private = seed(
        &pool,
        caller,
        caller_group,
        "group",
        std::str::from_utf8(&bytes).expect("utf8"),
        &["label-dedup-profile"],
        "2026-10-02T00:00:00Z",
    )
    .await;
    let own = plan_ok(
        &server,
        &viewer,
        plan_params_claim(&own_private.to_string(), &hash, DEDUP),
        Some(&auth),
    )
    .await;
    assert_eq!(own["profile_hash"], hash, "{own}");
    assert_eq!(
        own["profile_source"],
        json!({"kind": "claim", "claim_id": own_private.to_string()}),
        "the caller's own private profile claim, read as the caller: {own}"
    );

    // Missing, and another group's private claim with the very same bytes:
    // one answer, indistinguishable but for the id.
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "profile-owner").await;
    let private = seed(
        &pool,
        stranger,
        stranger_group,
        "group",
        std::str::from_utf8(&bytes).expect("utf8"),
        &["label-dedup-profile"],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let missing = Uuid::new_v4();
    let not_found = |id: Uuid| {
        let (server, viewer, auth, hash) = (&server, &viewer, &auth, &hash);
        async move {
            plan_label_dedup(
                server,
                viewer,
                plan_params_claim(&id.to_string(), hash, DEDUP),
                Some(auth),
            )
            .await
            .expect_err("no readable profile claim")
        }
    };
    let (gone, hidden) = (not_found(missing).await, not_found(private).await);
    assert_eq!(code(&gone), "PROFILE_NOT_FOUND", "{gone:?}");
    assert_eq!(code(&hidden), "PROFILE_NOT_FOUND", "{hidden:?}");
    assert_eq!(
        gone.message.replace(&missing.to_string(), "X"),
        hidden.message.replace(&private.to_string(), "X"),
        "an unreadable profile claim is indistinguishable from a missing one"
    );
}

/// On stdio the agent talking to the process must not choose its own
/// profile, which is why inline JSON is refused there; a claim is something
/// that agent can write. So `profile_claim_id` is read on stdio only when the
/// process was started with a pin, and the pin is checked BEFORE the claim is
/// read (backlog 2f1671b1). On an application-role server, the server agent's
/// own GROUP-PRIVATE profile claim loads (only a stamped read sees it) and
/// applies; a stranger's private claim with the same bytes is not found.
#[sqlx::test(migrations = "../../migrations")]
async fn stdio_reads_a_stored_profile_only_under_a_pin_and_as_its_own_viewer(pool: PgPool) {
    let bytes = profile_bytes();
    let hash = profile_hash(&bytes);
    let (pinned, agent, group, viewer) =
        app_role_server(&pool, config(None, Some(hash.as_str()), 5000)).await;
    let (unpinned, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (other_pin, _, _, _) = app_role_server(
        &pool,
        config(
            None,
            Some(profile_hash(&profile_bytes_respaced()).as_str()),
            5000,
        ),
    )
    .await;
    let text = std::str::from_utf8(&bytes).expect("utf8");
    let mine = seed(
        &pool,
        agent,
        group,
        "group",
        text,
        &["label-dedup-profile"],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "profile-owner").await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "group",
        text,
        &["label-dedup-profile"],
        "2026-10-02T00:00:00Z",
    )
    .await;
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;

    // No pin: refused, though the claim exists, is readable and matches.
    let p = plan_params_claim(&mine.to_string(), &hash, DEDUP);
    let err = plan_label_dedup(&unpinned, &viewer, p.clone(), None)
        .await
        .expect_err("stdio without a pin");
    assert_eq!(code(&err), "PROFILE_CLAIM_REFUSED", "{err:?}");

    // A pin that is not profile_hash: refused before any read, so even a
    // claim id that names nothing answers HASH_MISMATCH, not NOT_FOUND.
    let err = plan_label_dedup(
        &other_pin,
        &viewer,
        plan_params_claim(&Uuid::new_v4().to_string(), &hash, DEDUP),
        None,
    )
    .await
    .expect_err("profile_hash is not the pin");
    assert_eq!(code(&err), "PROFILE_HASH_MISMATCH", "{err:?}");

    // Pinned: the server agent's own private profile claim loads and applies.
    let plan = plan_ok(&pinned, &viewer, p.clone(), None).await;
    assert_eq!(plan["profile_hash"], hash, "{plan}");
    assert_eq!(
        plan["profile_source"],
        json!({"kind": "claim", "claim_id": mine.to_string()}),
        "{plan}"
    );
    let out = apply_ok(&pinned, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["status"], "applied", "{out}");
    assert!(is_marked_onto(&pool, loser, survivor).await, "{out}");

    // A stranger's private claim with the same bytes is not found.
    let err = plan_label_dedup(
        &pinned,
        &viewer,
        plan_params_claim(&theirs.to_string(), &hash, DEDUP),
        None,
    )
    .await
    .expect_err("a stranger's private profile claim");
    assert_eq!(code(&err), "PROFILE_NOT_FOUND", "{err:?}");
}

// ── Visibility ──────────────────────────────────────────────────────────────

/// On an application-role server: the server agent's own GROUP-PRIVATE
/// family row is planned (only a stamped read can see it), and a stranger's
/// private row with the same id is invisible, nowhere in the output.
#[sqlx::test(migrations = "../../migrations")]
async fn the_plan_reads_the_callers_private_rows_and_never_a_strangers(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-stranger").await;

    let mine_public = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let mine_private = seed(
        &pool,
        agent,
        group,
        "group",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "group",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;

    let plan = plan_ok(
        &server,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes), DEDUP),
        None,
    )
    .await;
    assert_eq!(plan["coverage"]["members"], 2, "{plan}");
    let text = plan.to_string();
    assert!(
        text.contains(&mine_private.to_string()),
        "the caller's private row is planned: {plan}"
    );
    assert!(text.contains(&mine_public.to_string()), "{plan}");
    assert!(
        !text.contains(&theirs.to_string()),
        "a stranger's private row is invisible: {plan}"
    );
    let cluster = &plan["clusters"][0];
    assert_eq!(cluster["survivor"], mine_public.to_string(), "{plan}");

    // Control: the stranger's own viewer over HTTP reads its row.
    let stranger_viewer = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(stranger),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: s(&["claims:read"]),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let theirs_plan = plan_ok(
        &server,
        &stranger_viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await;
    assert!(
        theirs_plan.to_string().contains(&theirs.to_string()),
        "{theirs_plan}"
    );
}

// ── max_claims ──────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn max_claims_above_the_cap_is_clamped_reported_and_enforced(pool: PgPool) {
    let bytes = profile_bytes();
    let (agent, group) = fixture::seed_agent_with_group(&pool, "item-cap").await;
    for (c, t) in [
        (PUMP_A, "2026-10-01T00:00:00Z"),
        (PUMP_B, "2026-09-01T00:00:00Z"),
        (ROOF, "2026-09-02T00:00:00Z"),
    ] {
        seed(&pool, agent, group, "public", c, &[FAMILY], t).await;
    }
    let (_caller, auth, viewer) = seed_caller(&pool, &["claims:read"]).await;

    let capped = superuser_server(&pool, config(None, None, 2)).await;
    let mut p = plan_params_json(&bytes, DEDUP);
    p.max_claims = Some(1000);
    let plan = plan_ok(&capped, &viewer, p.clone(), Some(&auth)).await;
    assert_eq!(plan["max_claims"]["requested"], 1000, "{plan}");
    assert_eq!(plan["max_claims"]["effective"], 2, "{plan}");
    assert_eq!(plan["max_claims"]["clamped"], true, "{plan}");
    assert_eq!(plan["coverage"]["members"], 2, "{plan}");
    assert_eq!(
        plan["coverage"]["truncated"], true,
        "the clamp is enforced: {plan}"
    );

    // Control: under a larger cap the same request is not clamped.
    let roomy = superuser_server(&pool, config(None, None, 5000)).await;
    let plan = plan_ok(&roomy, &viewer, p, Some(&auth)).await;
    assert_eq!(plan["max_claims"]["effective"], 1000, "{plan}");
    assert_eq!(plan["max_claims"]["clamped"], false, "{plan}");
    assert_eq!(plan["coverage"]["members"], 3, "{plan}");
    assert_eq!(plan["coverage"]["truncated"], false, "{plan}");
}

// ── Apply refusals ──────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn a_truncated_plan_refuses_apply_and_writes_nothing(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let a = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let b = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let c = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let ids = [a, b, c];
    let before = snapshot(&pool, &ids).await;

    let mut p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    p.max_claims = Some(2);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    assert_eq!(plan["coverage"]["truncated"], true, "{plan}");
    assert!(
        !unit_writes(&plan).is_empty(),
        "the prefix alone has writes: {plan}"
    );
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["status"], "refused", "{out}");
    assert_eq!(out["refusal"]["code"], "TRUNCATED", "{out}");
    assert_eq!(snapshot(&pool, &ids).await, before, "nothing written");

    // Control: the whole family read, the same apply writes.
    p.max_claims = Some(10);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["status"], "applied", "{out}");
    assert_ne!(snapshot(&pool, &ids).await, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn plan_drift_refuses_apply_writes_nothing_and_returns_the_fresh_plan(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let a = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let b = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let stale = plan_ok(&server, &viewer, p.clone(), None).await;

    // A third member joins the cluster: the writes change.
    let c = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let ids = [a, b, c];
    let before = snapshot(&pool, &ids).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&stale)), None).await;
    assert_eq!(out["status"], "refused", "{out}");
    assert_eq!(out["refusal"]["code"], "PLAN_DRIFT", "{out}");
    let fresh = &out["plan"];
    assert_ne!(fresh["plan_hash"], stale["plan_hash"], "{out}");
    assert!(
        fresh.to_string().contains(&c.to_string()),
        "the fresh plan names the new member: {out}"
    );
    assert_eq!(snapshot(&pool, &ids).await, before, "nothing written");

    // Control: applying the fresh hash writes.
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(fresh)), None).await;
    assert_eq!(out["status"], "applied", "{out}");
    assert_ne!(snapshot(&pool, &ids).await, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_read_only_server_refuses_apply(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0xA7u8; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    let read_only = EpiGraphMcpFull::new(pool.clone(), signer, embedder, true)
        .with_scoped_pool(scoped)
        .with_label_dedup_config(config(Some(&root), None, 5000));
    let writable = superuser_server(&pool, config(Some(&root), None, 5000)).await;
    let agent = writable.server_agent_id().await.expect("agent");
    let group = personal_group_of(&pool, agent).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let a = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let b = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[a, b]).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&read_only, &viewer, p.clone(), None).await;
    let err = apply_label_dedup(
        &read_only,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        None,
    )
    .await
    .expect_err("read-only");
    assert!(err.message.contains("read-only"), "{err:?}");
    assert_eq!(snapshot(&pool, &[a, b]).await, before);

    // Control: the writable twin applies the same plan.
    let out = apply_ok(
        &writable,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        None,
    )
    .await;
    assert_eq!(out["status"], "applied", "{out}");
    assert_ne!(snapshot(&pool, &[a, b]).await, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_plan_hash_covers_the_profile_hash(pool: PgPool) {
    let a_bytes = profile_bytes();
    let b_bytes = profile_bytes_respaced();
    assert_ne!(
        profile_hash(&a_bytes),
        profile_hash(&b_bytes),
        "precondition"
    );
    let (agent, group) = fixture::seed_agent_with_group(&pool, "item-hash").await;
    seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let server = superuser_server(&pool, config(None, None, 5000)).await;
    let (_caller, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;

    let pa = plan_params_json(&a_bytes, DEDUP);
    let pb = plan_params_json(&b_bytes, DEDUP);
    let plan_a = plan_ok(&server, &viewer, pa.clone(), Some(&auth)).await;
    let plan_b = plan_ok(&server, &viewer, pb.clone(), Some(&auth)).await;
    assert_eq!(
        unit_writes(&plan_a),
        unit_writes(&plan_b),
        "same rules, same writes"
    );
    assert!(!unit_writes(&plan_a).is_empty());
    assert_ne!(
        plan_a["plan_hash"], plan_b["plan_hash"],
        "the profile hash is covered"
    );

    // Applying A's hash under profile B is drift: nothing is written.
    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&pb, &plan_hash(&plan_a)),
        Some(&auth),
    )
    .await;
    assert_eq!(out["status"], "refused", "{out}");
    assert_eq!(out["refusal"]["code"], "PLAN_DRIFT", "{out}");
}

// ── Unit atomicity ──────────────────────────────────────────────────────────

/// Over HTTP, on the application role: the caller's group owns the survivor
/// and one loser; a stranger's group owns the other loser. The cluster unit
/// fails as a whole (the survivor gets no carry labels, the owned loser is not
/// retired), the plan's write_check predicted the refusal, and a later unit (a
/// close-out) still commits. A member the database would refuse is refused by
/// the gate before any mark lands:
/// `a_member_the_database_would_refuse_is_refused_before_any_mark_on_stdio`.
///
/// On the application role because the member check is a membership answer:
/// on a superuser harness every session is privileged and controls every
/// group, so the stranger's claim would read as owned.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mixed_owner_cluster_goes_to_review_and_later_units_continue(pool: PgPool) {
    let bytes = profile_bytes();
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-other").await;

    let survivor = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let owned_loser = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let foreign_loser = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let fence = seed(
        &pool,
        caller,
        caller_group,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let cluster_ids = [survivor, owned_loser, foreign_loser];
    let before = snapshot(&pool, &cluster_ids).await;

    let p = plan_params_json(&bytes, ALL);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    assert_eq!(
        plan["clusters"][0]["survivor"],
        survivor.to_string(),
        "{plan}"
    );
    let unit = format!("cluster:{survivor}");
    let marked: Vec<String> = unit_marks(&plan, &unit)
        .iter()
        .map(|m| m["dup"].as_str().expect("dup").to_string())
        .collect();
    assert_eq!(
        sorted(marked),
        sorted(vec![owned_loser.to_string(), foreign_loser.to_string()]),
        "precondition: the unit marks both losers: {plan}"
    );
    let check = unit_check(&plan, &unit);
    assert_eq!(check["applies"], false, "predicted: {plan}");
    assert_eq!(check["review"], true, "predicted: {plan}");
    assert!(names_foreign_member(check, foreign_loser), "{plan}");
    let fence_check = plan["write_check"]
        .as_array()
        .expect("write_check")
        .iter()
        .find(|c| c["claim_id"] == fence.to_string())
        .cloned()
        .unwrap_or_else(|| panic!("no write_check for {fence}: {plan}"));
    assert_eq!(fence_check["writable"], true, "{plan}");

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(out["status"], "applied", "{out}");
    let cluster = result_for(&out, &unit);
    assert_eq!(cluster["ok"], false, "{out}");
    assert_eq!(cluster["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert!(
        in_review(&out, &unit),
        "a cross-owner cluster is for review: {out}"
    );
    assert_eq!(
        snapshot(&pool, &cluster_ids).await,
        before,
        "nothing of the cluster unit landed, the owned loser's mark included"
    );
    for (field, id) in [("applied_units", survivor), ("applied_marks", owned_loser)] {
        assert!(
            !out[field].to_string().contains(&id.to_string()),
            "a refused unit is not in {field}: {out}"
        );
    }

    assert_eq!(
        result_for(&out, &format!("closeout:{fence}"))["ok"],
        true,
        "{out}"
    );
    assert!(
        labels_of(&pool, fence)
            .await
            .contains(&"resolved".to_string()),
        "the later unit committed"
    );
    assert_eq!(out["counts"]["failed"], 1, "{out}");
}

/// The identity edge an applied mark writes (backlog `dae795f8`) is attested
/// at INSERT by the SERVER's key, never the calling agent's: it verifies as a
/// valid v1 signature over the row as stored, by the agent holding the key
/// every test server signs with, and that agent is not the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn an_applied_marks_identity_edge_is_signed_by_the_server_not_the_caller(pool: PgPool) {
    use epigraph_crypto::{AgentSigner, SignatureScheme};
    use epigraph_db::repos::EdgeSignatureRepository;

    let bytes = profile_bytes();
    let server = superuser_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let survivor = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(out["status"], "applied", "{out}");
    assert!(
        is_marked_onto(&pool, loser, survivor).await,
        "precondition: the apply marked the loser onto the survivor: {out}"
    );

    let edge: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'same_as' AND valid_to IS NULL AND properties ? 'dedup'",
    )
    .bind(loser)
    .bind(survivor)
    .fetch_one(&pool)
    .await
    .expect("the mark's identity edge");
    let server_key = AgentSigner::from_bytes(&[0xA7u8; 32])
        .expect("signer")
        .public_key();
    let signer: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE public_key = $1")
        .bind(server_key.as_slice())
        .fetch_one(&pool)
        .await
        .expect("the server's signer agent");
    assert_ne!(signer, caller, "precondition: the caller is not the server");

    let (_scoped, admin) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let check = EdgeSignatureRepository::verify_conn(&mut conn, &admin, edge)
        .await
        .expect("verify")
        .expect("the identity edge is readable");
    assert!(
        check.signed && check.signature_valid,
        "the identity edge is signed and verifies: {check:?}"
    );
    assert_eq!(
        check.signature_scheme,
        Some(SignatureScheme::V1),
        "{check:?}"
    );
    assert_eq!(check.content_matches, Some(true), "{check:?}");
    assert_eq!(
        check.signer_id,
        Some(signer),
        "signed by the server: {check:?}"
    );
    assert_ne!(
        check.signer_id,
        Some(caller),
        "not by the caller: {check:?}"
    );
}

/// The transport an ownership arm runs over (backlog d4890b22: the arms below
/// ran on stdio only).
#[derive(Debug, Clone, Copy)]
enum Transport {
    /// An application-role server, the server agent as the write identity,
    /// the profile from `profile_path`.
    Stdio,
    /// The superuser-backed server, a `claims:write` caller as the write
    /// identity, the profile as inline `profile_json`.
    Http,
}

/// The identity an arm plans and applies as, on `t`.
struct Caller {
    server: EpiGraphMcpFull,
    agent: Uuid,
    group: Uuid,
    viewer: Viewer,
    auth: Option<epigraph_auth::AuthContext>,
}

async fn caller_on(pool: &PgPool, t: Transport, bytes: &[u8], families: &[&str]) -> Caller {
    match t {
        Transport::Stdio => {
            let root = profile_root(bytes);
            let (server, agent, group, viewer) =
                app_role_server(pool, config_allowing(Some(&root), None, 5000, families)).await;
            Caller {
                server,
                agent,
                group,
                viewer,
                auth: None,
            }
        }
        Transport::Http => {
            // The application role, as for stdio: ownership is a membership
            // answer, and a superuser session controls every group.
            let (server, _, _, _) =
                app_role_server(pool, config_allowing(None, None, 5000, families)).await;
            let (agent, auth, viewer) = seed_caller(pool, &["claims:write"]).await;
            let group = personal_group_of(pool, agent).await;
            Caller {
                server,
                agent,
                group,
                viewer,
                auth: Some(auth),
            }
        }
    }
}

/// The plan arguments for `bytes` on `t`.
fn params_on(t: Transport, bytes: &[u8], sections: &[&str]) -> PlanLabelDedupParams {
    match t {
        Transport::Stdio => plan_params_path("profile.json", &profile_hash(bytes), sections),
        Transport::Http => plan_params_json(bytes, sections),
    }
}

/// Every write target takes the ownership check a cluster member takes (A4):
/// a stranger's past-due claim in the stranger's own group (its close-out
/// would add `resolved`) fails alone with `TARGET_NOT_OWNED` and stays
/// byte-identical, and the caller's own close-out and hygiene in the same
/// apply commit. A claim's owner is its owner GROUP (ownership P1), so a
/// stranger's retired claim filed in the caller's OWN group is the caller's
/// to tidy: its hygiene write commits too.
async fn a_target_the_caller_does_not_own_fails_alone(pool: PgPool, t: Transport) {
    let bytes = profile_bytes();
    let c = caller_on(&pool, t, &bytes, &[FAMILY]).await;
    let (agent, group) = (c.agent, c.group);
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-closeout").await;
    let mine = seed(
        &pool,
        agent,
        group,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        GATE,
        &[FAMILY],
        "2026-07-02T00:00:00Z",
    )
    .await;
    let my_retired = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY, "tracked-item-duplicate"],
        "2026-09-05T00:00:00Z",
    )
    .await;
    let their_retired = seed(
        &pool,
        stranger,
        group,
        "public",
        PUMP_A,
        &[FAMILY, "tracked-item-duplicate"],
        "2026-09-06T00:00:00Z",
    )
    .await;
    let foreign = [theirs];
    let foreign_before = snapshot(&pool, &foreign).await;

    let p = params_on(t, &bytes, ALL);
    let plan = plan_ok(&c.server, &c.viewer, p.clone(), c.auth.as_ref()).await;
    assert_eq!(plan["past_due"].as_array().map(Vec::len), Some(2), "{plan}");
    for id in foreign {
        let unit = unit_writes(&plan)
            .into_iter()
            .find(|u| u["writes"][0]["claim_id"] == id.to_string())
            .unwrap_or_else(|| panic!("no unit writes {id}: {plan}"));
        let name = unit["unit"].as_str().expect("unit").to_string();
        assert_eq!(
            unit_check(&plan, &name)["applies"],
            false,
            "predicted ({t:?}): {plan}"
        );
    }
    let out = apply_ok(
        &c.server,
        &c.viewer,
        apply_params(&p, &plan_hash(&plan)),
        c.auth.as_ref(),
    )
    .await;
    let unit = format!("closeout:{theirs}");
    let failed = result_for(&out, &unit);
    assert_eq!(failed["ok"], false, "{t:?}: {out}");
    assert_eq!(failed["code"], "TARGET_NOT_OWNED", "{t:?}: {out}");
    assert!(!in_review(&out, &unit), "{out}");
    assert_eq!(snapshot(&pool, &foreign).await, foreign_before);
    for unit in [
        format!("closeout:{mine}"),
        format!("hygiene:{my_retired}"),
        format!("hygiene:{their_retired}"),
    ] {
        assert_eq!(result_for(&out, &unit)["ok"], true, "{t:?}: {out}");
    }
    assert!(labels_of(&pool, mine)
        .await
        .contains(&"resolved".to_string()));
    for retired in [my_retired, their_retired] {
        assert!(!labels_of(&pool, retired)
            .await
            .contains(&FAMILY.to_string()));
    }
}

/// The plan predicts a label write exactly as apply enforces it. A stdio
/// server agent live-linked to a human operator holds no membership of the
/// operator's team, but migration 392's operator-team grant lets it write that
/// team's claims' labels, and the gate's label verb counts the grant. So a
/// past-due team claim's close-out (it adds `resolved`) is predicted writable
/// and the unit applies, and apply commits it. Predicting from the viewer's
/// membership list alone would call it unwritable while apply admits it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_label_write_through_the_operator_team_grant_is_predicted_as_applied(pool: PgPool) {
    let bytes = profile_bytes();
    let c = caller_on(&pool, Transport::Stdio, &bytes, &[FAMILY]).await;
    let (op, _) = fixture::seed_human_operator(&pool, "ld-392-operator").await;
    let team = fixture::verb_team_group(&pool, "Synthetic dedup team", op).await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, c.agent, op)
        .await
        .expect("live operator link");
    drop(conn);
    assert!(
        !fixture::has_unrevoked_row(&pool, team, c.agent).await,
        "PREMISE: the server agent holds no team membership"
    );
    assert!(
        !c.viewer.writable_groups().contains(&team),
        "PREMISE: the viewer's membership list does not write the team"
    );
    let item = seed(
        &pool,
        op,
        team,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;

    let p = params_on(Transport::Stdio, &bytes, &["closeout"]);
    let plan = plan_ok(&c.server, &c.viewer, p.clone(), c.auth.as_ref()).await;
    let unit = format!("closeout:{item}");
    let check = plan["write_check"]
        .as_array()
        .expect("write_check")
        .iter()
        .find(|w| w["claim_id"] == item.to_string())
        .cloned()
        .unwrap_or_else(|| panic!("no write_check for the team item: {plan}"));
    assert_eq!(check["writable"], true, "{plan}");
    assert_eq!(check["resolved_gate"], "ok", "{plan}");
    assert_eq!(unit_check(&plan, &unit)["applies"], true, "{plan}");

    let out = apply_ok(
        &c.server,
        &c.viewer,
        apply_params(&p, &plan_hash(&plan)),
        c.auth.as_ref(),
    )
    .await;
    assert_eq!(result_for(&out, &unit)["ok"], true, "{out}");
    assert!(labels_of(&pool, item)
        .await
        .contains(&"resolved".to_string()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_target_the_caller_does_not_own_fails_only_its_own_unit(pool: PgPool) {
    a_target_the_caller_does_not_own_fails_alone(pool, Transport::Stdio).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_target_the_caller_does_not_own_fails_only_its_own_unit_over_http(pool: PgPool) {
    a_target_the_caller_does_not_own_fails_alone(pool, Transport::Http).await;
}

const SIGNAL: &str = "tracked-signal";

/// A lifecycle unit (an aged-out signal) whose target the caller does not own
/// takes the same `other_targets` ownership check as a hygiene or close-out
/// target: the stranger's aged-out signal fails alone with `TARGET_NOT_OWNED`
/// and stays byte-identical, and the caller's own aged-out signal in the same
/// apply commits (backlog effa09d9).
async fn a_lifecycle_target_not_owned_fails_alone(pool: PgPool, t: Transport) {
    let mut profile = profile_value();
    profile["lifecycle"] = json!({
        "signal_family_label": SIGNAL,
        "signal_family_kind": "index",
        "signal_exclude_labels": ["resolved"],
        "target_exclude_labels": [],
        "age_key": ["created_at"],
        "max_age_days": 30,
        "graduate_add": ["resolved", "{run_tag}"],
        "age_out_add": ["resolved", "{run_tag}"]
    });
    let bytes = serde_json::to_vec(&profile).expect("json");
    let c = caller_on(&pool, t, &bytes, &[FAMILY, SIGNAL]).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "signal-other").await;
    // Two signals well past max_age_days on AS_OF, with no strong id any
    // member carries: both age out (neither graduates).
    let mine = seed(
        &pool,
        c.agent,
        c.group,
        "public",
        "Culvert inspection lead | Acme Roads Office | ref ACME-310001",
        &[SIGNAL],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        "Bridge deck inspection lead | Acme Roads Office | ref ACME-310002",
        &[SIGNAL],
        "2026-08-02T00:00:00Z",
    )
    .await;
    let foreign_before = snapshot(&pool, &[theirs]).await;

    let p = params_on(t, &bytes, &["lifecycle"]);
    let plan = plan_ok(&c.server, &c.viewer, p.clone(), c.auth.as_ref()).await;
    let (my_unit, their_unit) = (format!("lifecycle:{mine}"), format!("lifecycle:{theirs}"));
    for unit in [&my_unit, &their_unit] {
        assert!(
            unit_writes(&plan)
                .iter()
                .any(|u| u["unit"] == unit.as_str()),
            "precondition: the plan ages out {unit}: {plan}"
        );
    }
    assert_eq!(
        unit_check(&plan, &their_unit)["applies"],
        false,
        "predicted ({t:?}): {plan}"
    );

    let out = apply_ok(
        &c.server,
        &c.viewer,
        apply_params(&p, &plan_hash(&plan)),
        c.auth.as_ref(),
    )
    .await;
    let failed = result_for(&out, &their_unit);
    assert_eq!(failed["ok"], false, "{t:?}: {out}");
    assert_eq!(failed["code"], "TARGET_NOT_OWNED", "{t:?}: {out}");
    assert_eq!(snapshot(&pool, &[theirs]).await, foreign_before);
    assert_eq!(result_for(&out, &my_unit)["ok"], true, "{t:?}: {out}");
    let mine_after = labels_of(&pool, mine).await;
    assert!(
        mine_after.contains(&"resolved".to_string()) && mine_after.contains(&RUN_TAG.to_string()),
        "the caller's own aged-out signal got age_out_add: {mine_after:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_lifecycle_target_the_caller_does_not_own_fails_only_its_own_unit(pool: PgPool) {
    a_lifecycle_target_not_owned_fails_alone(pool, Transport::Stdio).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_lifecycle_target_the_caller_does_not_own_fails_only_its_own_unit_over_http(
    pool: PgPool,
) {
    a_lifecycle_target_not_owned_fails_alone(pool, Transport::Http).await;
}

/// The lifecycle GRADUATE branch (backlog d4890b22: every lifecycle arm
/// above ages its signals out). A signal carrying the strong id of a live
/// family member graduates into it: the plan names the member as its target,
/// apply writes `graduate_add` (with `{target}` bound to the member) onto the
/// SIGNAL only, and never touches the target. A graduated signal is a write
/// target like any other: the stranger's signal, graduating into the
/// caller's own member, fails alone with `TARGET_NOT_OWNED` and stays
/// byte-identical, while the caller's own graduation in the same apply
/// commits. No `max_age_days`, so neither signal could age out instead.
async fn a_graduated_signal_is_written_only_when_owned(pool: PgPool, t: Transport) {
    let mut profile = profile_value();
    profile["lifecycle"] = json!({
        "signal_family_label": SIGNAL,
        "signal_family_kind": "index",
        "signal_exclude_labels": ["resolved"],
        "target_exclude_labels": [],
        "graduate_add": ["resolved", "graduated-into:{target}"],
        "age_out_add": ["resolved", "aged-out"]
    });
    let bytes = serde_json::to_vec(&profile).expect("json");
    let c = caller_on(&pool, t, &bytes, &[FAMILY, SIGNAL]).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "signal-grad").await;
    // Two live members of the caller's, each carrying a strong id.
    let fence = seed(
        &pool,
        c.agent,
        c.group,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let gate = seed(
        &pool,
        c.agent,
        c.group,
        "public",
        GATE,
        &[FAMILY],
        "2026-07-02T00:00:00Z",
    )
    .await;
    // The caller's signal names FENCE's id; the stranger's names GATE's.
    let mine = seed(
        &pool,
        c.agent,
        c.group,
        "public",
        "Fence replacement lead | Acme Parks Office | ref ACME-555001",
        &[SIGNAL],
        "2026-10-10T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        "Gate motor lead | Acme Parks Office | ref ACME-555002",
        &[SIGNAL],
        "2026-10-11T00:00:00Z",
    )
    .await;
    let untouched = [theirs, fence, gate];
    let before = snapshot(&pool, &untouched).await;

    let p = params_on(t, &bytes, &["lifecycle"]);
    let plan = plan_ok(&c.server, &c.viewer, p.clone(), c.auth.as_ref()).await;
    let action = |id: Uuid| -> Value {
        plan["lifecycle"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["id"] == id.to_string()))
            .cloned()
            .unwrap_or_else(|| panic!("no lifecycle action for {id}: {plan}"))
    };
    for (signal, target) in [(mine, fence), (theirs, gate)] {
        let a = action(signal);
        assert_eq!(
            (&a["kind"], &a["target"]),
            (&json!("graduated"), &json!(target.to_string())),
            "{signal} graduates into {target}: {plan}"
        );
        assert_eq!(
            a["add"],
            json!(["resolved", format!("graduated-into:{target}")]),
            "{plan}"
        );
    }
    let (my_unit, their_unit) = (format!("lifecycle:{mine}"), format!("lifecycle:{theirs}"));
    for (unit, signal) in [(&my_unit, mine), (&their_unit, theirs)] {
        let written: Vec<Value> = unit_writes(&plan)
            .into_iter()
            .find(|u| u["unit"] == unit.as_str())
            .and_then(|u| u["writes"].as_array().cloned())
            .unwrap_or_else(|| panic!("no write unit {unit}: {plan}"))
            .iter()
            .map(|w| w["claim_id"].clone())
            .collect();
        assert_eq!(
            written,
            vec![json!(signal.to_string())],
            "a graduation writes its signal only, never its target: {plan}"
        );
    }
    assert_eq!(
        unit_check(&plan, &their_unit)["applies"],
        false,
        "predicted ({t:?}): {plan}"
    );
    assert_eq!(
        unit_check(&plan, &my_unit)["applies"],
        true,
        "predicted ({t:?}): {plan}"
    );

    let out = apply_ok(
        &c.server,
        &c.viewer,
        apply_params(&p, &plan_hash(&plan)),
        c.auth.as_ref(),
    )
    .await;
    let failed = result_for(&out, &their_unit);
    assert_eq!(failed["ok"], false, "{t:?}: {out}");
    assert_eq!(failed["code"], "TARGET_NOT_OWNED", "{t:?}: {out}");
    assert_eq!(result_for(&out, &my_unit)["ok"], true, "{t:?}: {out}");
    assert_eq!(
        snapshot(&pool, &untouched).await,
        before,
        "the stranger's signal and both targets are byte-identical"
    );
    assert_eq!(
        sorted(labels_of(&pool, mine).await),
        sorted(s(&[SIGNAL, "resolved", &format!("graduated-into:{fence}")])),
        "the caller's signal got graduate_add, bound to its target"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_graduated_signal_is_written_only_when_owned_on_stdio(pool: PgPool) {
    a_graduated_signal_is_written_only_when_owned(pool, Transport::Stdio).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_graduated_signal_is_written_only_when_owned_over_http(pool: PgPool) {
    a_graduated_signal_is_written_only_when_owned(pool, Transport::Http).await;
}

/// `plan_label_dedup` is a read. For an identity that cannot open a write
/// transaction (its viewer has no live writable group membership), write_check
/// predicts every mark refused, with the reason, and the plan still answers
/// instead of failing (backlog effa09d9). Positive control: the same plan
/// while the membership is live predicts the mark may apply.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_for_an_identity_with_no_writable_group_predicts_its_marks_refused(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let a = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let c = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);

    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let survivor: Uuid = plan["clusters"][0]["survivor"]
        .as_str()
        .and_then(|x| x.parse().ok())
        .unwrap_or_else(|| panic!("precondition: one cluster: {plan}"));
    let loser = if survivor == a { c } else { a };
    let unit = format!("cluster:{survivor}");
    let live = mark_check(unit_check(&plan, &unit), loser);
    assert_eq!(live["may_mark"], true, "control, membership live: {plan}");

    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() \
          WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(agent)
    .execute(&pool)
    .await
    .expect("revoke every membership");
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    assert!(
        viewer.writable_groups().is_empty(),
        "precondition: no writable group"
    );

    let plan = first_text(
        &plan_label_dedup(&server, &viewer, p, None)
            .await
            .expect("a read-only plan answers without a writable group"),
    );
    let check = unit_check(&plan, &unit);
    assert_eq!(check["applies"], false, "{plan}");
    let refused = mark_check(check, loser);
    assert_eq!(refused["may_mark"], false, "{plan}");
    let reason = refused["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("no write transaction for this identity")
            && reason.contains("no live writable group membership"),
        "the refusal names why: {plan}"
    );
}

// ── Apply, idempotency and revert ───────────────────────────────────────────

/// The revert input an apply response carries, verbatim.
fn revert_params(apply: &Value) -> RevertLabelDedupParams {
    serde_json::from_value(json!({
        "applied_units": apply["applied_units"],
        "applied_marks": apply["applied_marks"],
    }))
    .expect("revert params")
}

/// A6. On an application-role server over stdio whose administrative
/// connection runs as `epigraph_maintenance`, every claim the server agent's
/// own: apply hygiene, a cluster (one loser MARKED, the survivor relabelled)
/// and a close-out (the retirement label, gated); check the re-plan is empty;
/// then ONE `revert_label_dedup` of the apply's own response undoes the label
/// writes and then the mark. Every claim's labels, currency and `supersedes`
/// come back, no dedup identity edge stays in force, and the family plans
/// exactly as before. The same revert on a server WITHOUT the administrative
/// connection is refused before anything is written.
///
/// Byte-for-byte labels for every claim whose stored labels were already
/// sorted and distinct. The write path stores labels sorted and distinct, so a
/// claim stored in another order comes back with the same SET in sorted order:
/// that limit is pinned on `fence` below, not hidden by pre-sorted fixtures.
#[sqlx::test(migrations = "../../migrations")]
async fn one_revert_after_apply_restores_labels_marks_and_the_index(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server_with_maintenance(&pool, config(Some(&root), None, 5000)).await;
    let (no_admin, no_admin_agent, _, _) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    assert_eq!(no_admin_agent, agent, "precondition: one server agent");

    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &["src-b", FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let partial = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY, "tracked-item-duplicate"],
        "2026-09-05T00:00:00Z",
    )
    .await;
    // Stored out of order on purpose.
    let fence = seed(
        &pool,
        agent,
        group,
        "public",
        FENCE,
        &[FAMILY, "zeta", "alpha"],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let ids = [survivor, loser, partial, fence];
    // Another writer's claim that corroborates the loser: the dedup's repair
    // re-points its edge onto the survivor, and the revert must point it back.
    let (witness_author, witness_group) =
        fixture::seed_agent_with_group(&pool, "item-witness").await;
    let witness = seed(
        &pool,
        witness_author,
        witness_group,
        "public",
        "Inspection noted the pump station works",
        &["inspection"],
        "2026-09-02T00:00:00Z",
    )
    .await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'corroborates')",
    )
    .bind(witness)
    .bind(loser)
    .execute(&pool)
    .await
    .expect("witness edge");
    let witness_to = |target: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
                    AND relationship = 'corroborates' AND valid_to IS NULL",
            )
            .bind(witness)
            .bind(target)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };
    let before = snapshot(&pool, &ids).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), ALL);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["status"], "applied", "{out}");
    assert_eq!(out["counts"]["failed"], 0, "{out}");
    assert_eq!(
        (witness_to(loser).await, witness_to(survivor).await),
        (0, 1),
        "the cascade re-pointed another writer's edge onto the survivor"
    );
    assert_eq!(out["applied_plan_hash"], plan["plan_hash"], "{out}");

    // The loser is marked, not relabelled (D2): it keeps every label, and a
    // dedup identity edge carries the plan's provenance.
    assert!(is_marked_onto(&pool, loser, survivor).await, "{out}");
    let after = snapshot(&pool, &ids).await;
    assert_eq!(after[&loser].labels, before[&loser].labels, "{out}");
    let marks = out["applied_marks"].as_array().expect("applied_marks");
    assert_eq!(marks.len(), 1, "{out}");
    assert_eq!(marks[0]["dup"], loser.to_string(), "{out}");
    assert_eq!(marks[0]["canonical"], survivor.to_string(), "{out}");
    let provenance: Value = sqlx::query_scalar(
        "SELECT properties->'dedup' FROM edges WHERE source_id = $1 AND relationship = 'same_as' \
            AND valid_to IS NULL",
    )
    .bind(loser)
    .fetch_one(&pool)
    .await
    .expect("identity edge");
    assert_eq!(provenance["tool"], "label_dedup", "{provenance}");
    assert_eq!(provenance["run_tag"], RUN_TAG, "{provenance}");
    assert_eq!(provenance["plan_hash"], plan["plan_hash"], "{provenance}");
    assert_eq!(provenance["rule"], "strong_id", "{provenance}");
    assert_eq!(
        provenance["marked_by"],
        json!(agent.to_string()),
        "{provenance}"
    );
    let reason = plan["clusters"][0]["members"][0]["reason"].clone();
    assert!(reason.as_str().is_some_and(|r| !r.is_empty()), "{plan}");
    assert_eq!(provenance["matched_on"], reason, "{provenance}");
    assert!(marks[0]["identity_edge"].is_string(), "{out}");
    assert_eq!(
        marks[0]["cascade"]["status"], "applied",
        "the cascade ran on the administrative connection: {out}"
    );

    // Each applied_units record is exactly the change on the stored labels.
    let applied: Vec<AppliedLabelChange> =
        serde_json::from_value(out["applied_units"].clone()).expect("applied_units");
    assert!(
        applied
            .iter()
            .any(|c| c.claim_id == fence && c.labels_added.contains(&"resolved".to_string())),
        "{applied:?}"
    );
    assert!(
        applied
            .iter()
            .any(|c| c.claim_id == partial && c.labels_removed == s(&[FAMILY])),
        "{applied:?}"
    );
    for id in ids {
        let mut expect: Vec<String> = sorted(before[&id].labels.clone());
        for c in applied.iter().filter(|c| c.claim_id == id) {
            expect.retain(|l| !c.labels_removed.contains(l));
            expect.extend(c.labels_added.iter().cloned());
        }
        assert_eq!(
            sorted(expect),
            after[&id].labels,
            "applied_units is exact for {id}"
        );
    }

    // Idempotent: the applied family re-plans empty, and a second apply has
    // nothing to do.
    let again = plan_ok(&server, &viewer, p.clone(), None).await;
    assert!(unit_writes(&again).is_empty(), "{again}");
    let out2 = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&again)), None).await;
    assert_eq!(out2["status"], "nothing_to_do", "{out2}");

    // No administrative connection: refused, nothing written (not even the
    // label half, which alone would leave the mark without its labels).
    let err = revert_label_dedup(&no_admin, &viewer, revert_params(&out), None)
        .await
        .expect_err("an un-mark needs the administrative connection");
    assert_eq!(code(&err), "ADMIN_CONNECTION_REQUIRED", "{err:?}");
    // It names the operator path for the marks and the label-only revert.
    assert!(
        err.message
            .contains("`unmark_duplicate` CLI (`--applied-marks`)")
            && err.message.contains("`applied_units` only"),
        "{}",
        err.message
    );
    assert_eq!(snapshot(&pool, &ids).await, after, "nothing written");

    // THE REVERT: one call, the label writes newest first, then the mark.
    let reverted = first_text(
        &revert_label_dedup(&server, &viewer, revert_params(&out), None)
            .await
            .expect("revert"),
    );
    assert_eq!(reverted["status"], "reverted", "{reverted}");
    let steps = reverted["steps"].as_array().expect("steps");
    assert!(steps.iter().all(|st| st["ok"] == true), "{reverted}");
    let last = steps.last().expect("a step");
    assert_eq!(
        last["step"], "unmark",
        "the mark is undone last: {reverted}"
    );

    let restored = snapshot(&pool, &ids).await;
    for id in [survivor, loser, partial] {
        assert_eq!(restored[&id], before[&id], "byte-for-byte for {id}");
    }
    assert_eq!(
        restored[&fence].labels,
        sorted(before[&fence].labels.clone()),
        "the set comes back..."
    );
    assert_ne!(
        restored[&fence].labels, before[&fence].labels,
        "...in sorted order, not the stored order"
    );
    assert_eq!(
        identity_edges(&pool, loser).await,
        0,
        "the identity edge is retracted"
    );
    assert_eq!(
        (witness_to(loser).await, witness_to(survivor).await),
        (1, 0),
        "the reversal pointed the other writer's edge back"
    );

    // And the restored family plans exactly as before.
    let replanned = plan_ok(&server, &viewer, p, None).await;
    assert_eq!(replanned["plan_hash"], plan["plan_hash"]);
}

/// A revert un-marks only the dedup the apply made: a duplicate un-marked and
/// then marked onto ANOTHER claim since the apply makes the whole revert
/// refused (`UNMARK_REFUSED`) before anything is written, and it stays marked
/// onto that claim. Control: the same revert without the mark lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_never_unmarks_a_claim_marked_since_onto_another_claim(pool: PgPool) {
    use epigraph_mcp::tools::supersede::{mark_duplicate, unmark_duplicate};
    use epigraph_mcp::types::{MarkDuplicateParams, UnmarkDuplicateParams};
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server_with_maintenance(&pool, config(Some(&root), None, 5000)).await;
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    // Outside the family: the claim the loser is later marked onto by hand.
    let elsewhere = seed(
        &pool,
        agent,
        group,
        "public",
        "Pump station works register | Acme Water Authority",
        &["other-index"],
        "2026-09-10T00:00:00Z",
    )
    .await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert!(is_marked_onto(&pool, loser, survivor).await, "{out}");
    let survivor_applied = labels_of(&pool, survivor).await;
    assert_ne!(
        survivor_applied,
        s(&[FAMILY]),
        "precondition: the survivor was relabelled"
    );

    unmark_duplicate(
        &server,
        &viewer,
        UnmarkDuplicateParams {
            claim_id: loser.to_string(),
        },
        None,
    )
    .await
    .expect("un-mark by hand");
    mark_duplicate(
        &server,
        &viewer,
        MarkDuplicateParams {
            claim_id: loser.to_string(),
            canonical_id: elsewhere.to_string(),
            reason: None,
        },
        None,
    )
    .await
    .expect("re-mark by hand");
    assert!(is_marked_onto(&pool, loser, elsewhere).await);

    // Proved before anything is written: the whole revert is refused.
    let err = revert_label_dedup(&server, &viewer, revert_params(&out), None)
        .await
        .expect_err("the un-mark would undo another dedup");
    assert_eq!(code(&err), "UNMARK_REFUSED", "{err:?}");
    // And by the recorded canonical alone (an input without the edge id).
    let mut without_edge = revert_params(&out);
    for m in &mut without_edge.applied_marks {
        m.identity_edge = None;
    }
    let err = revert_label_dedup(&server, &viewer, without_edge, None)
        .await
        .expect_err("the un-mark would undo another dedup");
    assert_eq!(code(&err), "UNMARK_REFUSED", "{err:?}");
    assert!(
        err.message
            .contains(&format!("now a duplicate of {elsewhere}")),
        "{}",
        err.message
    );
    assert!(
        is_marked_onto(&pool, loser, elsewhere).await,
        "the later dedup is untouched"
    );
    assert_eq!(
        labels_of(&pool, survivor).await,
        survivor_applied,
        "nothing written, the label half included"
    );

    // Control: without the mark, the same revert's label half lands.
    let mut labels_only = revert_params(&out);
    labels_only.applied_marks.clear();
    let reverted = first_text(
        &revert_label_dedup(&server, &viewer, labels_only, None)
            .await
            .expect("label-only revert"),
    );
    assert_eq!(reverted["status"], "reverted", "{reverted}");
    assert_eq!(labels_of(&pool, survivor).await, s(&[FAMILY]));
}

/// A claim author's own duplicates only: a stranger's claim marked onto a
/// public family member (by a path that only gates the duplicate) must not
/// move the member's dates. It is left out of the plan and reported, and the
/// member closes on its own deadline.
#[sqlx::test(migrations = "../../migrations")]
async fn a_strangers_duplicate_never_moves_a_members_dates(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-squatter").await;
    let member = seed(
        &pool,
        agent,
        group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2026-10-01 | ref ACME-123456",
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2027-12-31 | ref ACME-123456",
        &["elsewhere"],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        epigraph_core::ClaimId::from_uuid(theirs),
        epigraph_core::ClaimId::from_uuid(member),
        &epigraph_db::DuplicateProvenance::new("mark_duplicate", "caller_asserted"),
    )
    .await
    .expect("a stranger's mark");
    drop(conn);

    let plan = plan_ok(
        &server,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes), &["closeout"]),
        None,
    )
    .await;
    assert_eq!(
        plan["coverage"]["foreign_duplicates_ignored"],
        json!([{"canonical": member.to_string(), "id": theirs.to_string()}]),
        "{plan}"
    );
    let due = plan["past_due"]
        .as_array()
        .expect("past_due")
        .iter()
        .find(|d| d["id"] == member.to_string())
        .unwrap_or_else(|| panic!("the member closes on its own deadline: {plan}"));
    assert_eq!(due["due"], "2026-10-01", "{plan}");
}

/// The index view applies the plan's owner rule by default: a duplicate a
/// stranger (another owner) marked onto a member's public canonical, carrying
/// a later deadline, is left out of `duplicates` and listed in
/// `foreign_duplicates_ignored`, so a digest that takes dates from the view
/// cannot be moved by it. The member's own duplicate is listed (control), and
/// `same_owner_only: false` returns both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_strangers_duplicate_is_left_out_of_the_index_view(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-squatter").await;
    let member = seed(
        &pool,
        agent,
        group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2026-10-01 | ref ACME-123456",
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let own = seed(
        &pool,
        agent,
        group,
        "public",
        "Pump station rehab works | Acme Water Authority | due: 2026-10-15 | ref ACME-123456",
        &["elsewhere"],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2027-12-31 | ref ACME-123456",
        &["elsewhere"],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire");
    for dup in [own, theirs] {
        epigraph_db::ClaimRepository::mark_duplicate_with_repair_attributed_conn(
            &mut conn,
            None,
            epigraph_core::ClaimId::from_uuid(dup),
            epigraph_core::ClaimId::from_uuid(member),
            &epigraph_db::DuplicateProvenance::new("mark_duplicate", "caller_asserted"),
        )
        .await
        .expect("mark");
    }
    drop(conn);

    let view = |params: Value| {
        let server = &server;
        let viewer = &viewer;
        async move {
            first_text(
                &label_dedup_index_view(
                    server,
                    viewer,
                    serde_json::from_value::<LabelDedupIndexViewParams>(params).expect("params"),
                    None,
                )
                .await
                .expect("index view"),
            )
        }
    };
    let ids = |v: &Value| -> Vec<String> {
        sorted(
            v["views"][0]["duplicates"]
                .as_array()
                .expect("duplicates")
                .iter()
                .map(|d| d["id"].as_str().expect("id").to_string())
                .collect(),
        )
    };

    let default = view(json!({"claim_ids": [member.to_string()]})).await;
    assert_eq!(ids(&default), vec![own.to_string()], "{default}");
    assert_eq!(
        default["foreign_duplicates_ignored"],
        json!([{"canonical": member.to_string(), "id": theirs.to_string()}]),
        "{default}"
    );
    assert_eq!(default["truncated"], false, "{default}");

    let all = view(json!({"claim_ids": [member.to_string()], "same_owner_only": false})).await;
    assert_eq!(
        ids(&all),
        sorted(vec![own.to_string(), theirs.to_string()]),
        "{all}"
    );
    assert_eq!(all["foreign_duplicates_ignored"], json!([]), "{all}");

    // The owner rule runs AFTER the `max_claims` cap, so `truncated` keeps its
    // meaning (more marked duplicates exist than were read) whichever owner
    // the cut-off row has. With a cap of one, the row read is the first in id
    // order: if it is the stranger's, nothing is listed and it is reported
    // ignored; if it is the member's, it is listed. Either way the second
    // duplicate was not read, so the view is truncated. Filtering before the
    // cap would leave one row, within the cap, and report it whole.
    let capped = view(json!({"claim_ids": [member.to_string()], "max_claims": 1})).await;
    assert_eq!(capped["truncated"], true, "{capped}");
    let first = std::cmp::min(own, theirs);
    if first == theirs {
        assert!(ids(&capped).is_empty(), "{capped}");
        assert_eq!(
            capped["foreign_duplicates_ignored"],
            json!([{"canonical": member.to_string(), "id": theirs.to_string()}]),
            "{capped}"
        );
    } else {
        assert_eq!(ids(&capped), vec![own.to_string()], "{capped}");
        assert_eq!(capped["foreign_duplicates_ignored"], json!([]), "{capped}");
    }
}

/// "Foreign" is a different OWNER GROUP, not a different author: control is
/// the owner group's (authorship grants nothing). Two duplicates are marked
/// onto a member owned by the caller's group: one written by an UNLINKED
/// colleague but owned by the member's own group, which is not foreign (it is
/// listed in the index view, and the plan does not ignore it), and one written
/// by the member's own author but owned by ANOTHER group, which is foreign (it
/// is left out of the view and reported in both `foreign_duplicates_ignored`).
/// An author-keyed rule answers both the other way round.
#[sqlx::test(migrations = "../../migrations")]
async fn a_duplicate_is_foreign_by_its_owner_group_not_its_author(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (colleague, other_group) = fixture::seed_agent_with_group(&pool, "dup-colleague").await;
    let member = seed(
        &pool,
        agent,
        group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2026-10-01 | ref ACME-123456",
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    // Another author, the member's own owner group: one owner.
    let same_group = seed(
        &pool,
        colleague,
        group,
        "public",
        "Pump station rehab works | Acme Water Authority | due: 2026-10-15 | ref ACME-123456",
        &["elsewhere"],
        "2026-09-02T00:00:00Z",
    )
    .await;
    // The member's own author, another owner group: another owner.
    let other_owner = seed(
        &pool,
        agent,
        other_group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2027-12-31 | ref ACME-123456",
        &["elsewhere"],
        "2026-09-01T00:00:00Z",
    )
    .await;
    assert_ne!(colleague, agent, "PREMISE: two authors");
    assert_ne!(other_group, group, "PREMISE: two owner groups");
    let mut conn = pool.acquire().await.expect("acquire");
    for dup in [same_group, other_owner] {
        epigraph_db::ClaimRepository::mark_duplicate_with_repair_attributed_conn(
            &mut conn,
            None,
            epigraph_core::ClaimId::from_uuid(dup),
            epigraph_core::ClaimId::from_uuid(member),
            &epigraph_db::DuplicateProvenance::new("mark_duplicate", "caller_asserted"),
        )
        .await
        .expect("mark");
    }
    drop(conn);
    let ignored = json!([{"canonical": member.to_string(), "id": other_owner.to_string()}]);

    let view = first_text(
        &label_dedup_index_view(
            &server,
            &viewer,
            serde_json::from_value::<LabelDedupIndexViewParams>(
                json!({"claim_ids": [member.to_string()]}),
            )
            .expect("params"),
            None,
        )
        .await
        .expect("index view"),
    );
    let listed: Vec<String> = view["views"][0]["duplicates"]
        .as_array()
        .expect("duplicates")
        .iter()
        .map(|d| d["id"].as_str().expect("id").to_string())
        .collect();
    assert_eq!(
        listed,
        vec![same_group.to_string()],
        "the same-group duplicate is listed, the other-group one is not: {view}"
    );
    assert_eq!(view["foreign_duplicates_ignored"], ignored, "{view}");

    let plan = plan_ok(
        &server,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes), &["closeout"]),
        None,
    )
    .await;
    assert_eq!(
        plan["coverage"]["foreign_duplicates_ignored"], ignored,
        "the plan ignores only the other-group duplicate: {plan}"
    );
}

/// The duplicates read is capped like the family read: a family whose one
/// member fits `max_claims` but whose marked duplicates do not is TRUNCATED
/// (apply refuses, nothing written), so a plan never closes a canonical on a
/// partial set of its duplicates' dates. The index view reports the same cap.
#[sqlx::test(migrations = "../../migrations")]
async fn duplicates_over_the_cap_truncate_the_read(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    for (content, at) in [
        (PUMP_B, "2026-09-01T00:00:00Z"),
        (PUMP_C, "2026-08-01T00:00:00Z"),
    ] {
        seed(&pool, agent, group, "public", content, &[FAMILY], at).await;
    }
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["counts"]["marks"], 2, "precondition: {out}");

    let mut capped = p.clone();
    capped.max_claims = Some(1);
    let plan = plan_ok(&server, &viewer, capped.clone(), None).await;
    assert_eq!(
        plan["coverage"]["members"], 1,
        "the member read fits: {plan}"
    );
    assert_eq!(plan["coverage"]["truncated"], true, "{plan}");
    let refused = apply_ok(
        &server,
        &viewer,
        apply_params(&capped, &plan_hash(&plan)),
        None,
    )
    .await;
    assert_eq!(refused["refusal"]["code"], "TRUNCATED", "{refused}");

    let view = first_text(
        &label_dedup_index_view(
            &server,
            &viewer,
            serde_json::from_value::<LabelDedupIndexViewParams>(
                json!({"claim_ids": [survivor.to_string()], "max_claims": 1}),
            )
            .expect("params"),
            None,
        )
        .await
        .expect("index view"),
    );
    assert_eq!(view["truncated"], true, "{view}");
    assert_eq!(
        view["views"][0]["duplicates"].as_array().map(Vec::len),
        Some(1),
        "{view}"
    );
}

/// The duplicates walk stops at `MAX_DUPLICATE_CHAIN_DEPTH`; a chain that goes
/// deeper must say so, not lose its tail silently. A chain of 17 marks
/// (d17 -> d16 -> ... -> d1 -> canonical): read from d1 it is 16 deep and
/// whole; read from the canonical it is TRUNCATED in the index view and in the
/// plan (so apply refuses, nothing written), and d17 is never returned.
#[sqlx::test(migrations = "../../migrations")]
async fn a_duplicate_chain_deeper_than_the_walk_bound_is_reported_truncated(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let canonical = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let bound =
        usize::try_from(epigraph_db::repos::claim::MAX_DUPLICATE_CHAIN_DEPTH).expect("bound");
    // chain[0] = d1 (marked onto the canonical) .. chain[bound] = d17.
    let mut chain = Vec::with_capacity(bound + 1);
    for i in 1..=bound + 1 {
        chain.push(
            seed(
                &pool,
                agent,
                group,
                "public",
                &format!(
                    "Pump station rehab link {i} | Acme Water Authority | due: 2026-11-20 \
                     | ref ACME-9{i:05}"
                ),
                &["chain-link"],
                "2026-09-01T00:00:00Z",
            )
            .await,
        );
    }
    // Deepest first, so every mark's canonical is current when it is marked.
    let mut conn = pool.acquire().await.expect("acquire");
    let mut marks: Vec<(Uuid, Uuid)> = (1..=bound)
        .rev()
        .map(|k| (chain[k], chain[k - 1]))
        .collect();
    marks.push((chain[0], canonical));
    for (dup, canon) in marks {
        epigraph_db::ClaimRepository::mark_duplicate_act_attributed_conn(
            &mut conn,
            None,
            epigraph_core::ClaimId::from_uuid(dup),
            epigraph_core::ClaimId::from_uuid(canon),
            &epigraph_db::DuplicateProvenance::new("test", "strong_id"),
        )
        .await
        .expect("mark");
    }
    drop(conn);

    let view_of = |id: Uuid| {
        let server = &server;
        let viewer = &viewer;
        async move {
            first_text(
                &label_dedup_index_view(
                    server,
                    viewer,
                    serde_json::from_value::<LabelDedupIndexViewParams>(
                        json!({"claim_ids": [id.to_string()]}),
                    )
                    .expect("params"),
                    None,
                )
                .await
                .expect("index view"),
            )
        }
    };
    let dup_ids = |view: &Value| -> Vec<String> {
        view["views"][0]["duplicates"]
            .as_array()
            .expect("duplicates")
            .iter()
            .map(|d| d["id"].as_str().expect("id").to_string())
            .collect()
    };

    // Control: exactly the bound deep, from d1. Whole, not truncated.
    let whole = view_of(chain[0]).await;
    assert_eq!(whole["truncated"], false, "{whole}");
    assert_eq!(dup_ids(&whole).len(), bound, "{whole}");
    assert!(
        dup_ids(&whole).contains(&chain[bound].to_string()),
        "d17 is 16 deep from d1: {whole}"
    );

    // One past the bound, from the canonical.
    let deep = view_of(canonical).await;
    assert_eq!(deep["truncated"], true, "{deep}");
    assert_eq!(dup_ids(&deep).len(), bound, "{deep}");
    assert!(
        !dup_ids(&deep).contains(&chain[bound].to_string()),
        "a duplicate past the bound is not returned: {deep}"
    );

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    assert_eq!(plan["coverage"]["truncated"], true, "{plan}");
    let mut ids = chain.clone();
    ids.push(canonical);
    let before = snapshot(&pool, &ids).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["status"], "refused", "{out}");
    assert_eq!(out["refusal"]["code"], "TRUNCATED", "{out}");
    assert_eq!(snapshot(&pool, &ids).await, before, "nothing written");
}

/// apply's canonical check holds its answer to the unit's commit. A
/// retirement of the canonical that is in flight (uncommitted) when apply
/// checks it is waited for and read, so the unit refuses ("no longer
/// current") instead of marking onto a claim that is retired a moment later,
/// a chain the plan never showed. The other unit of the same apply, whose
/// canonical nobody touches, applies (positive control).
#[sqlx::test(migrations = "../../migrations")]
async fn a_canonical_retired_while_apply_checks_it_is_never_marked_onto(pool: PgPool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let pump = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let roof = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-10-02T00:00:00Z",
    )
    .await;
    seed(
        &pool,
        agent,
        group,
        "public",
        ROOF_B,
        &[FAMILY],
        "2026-08-02T00:00:00Z",
    )
    .await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let mark_of = |member: Uuid| -> (String, Uuid, Uuid) {
        for u in unit_writes(&plan) {
            for m in u["marks"].as_array().cloned().unwrap_or_default() {
                if m["dup"] == member.to_string() || m["canonical"] == member.to_string() {
                    let id = |k: &str| m[k].as_str().expect(k).parse::<Uuid>().expect(k);
                    return (
                        u["unit"].as_str().expect("unit").to_string(),
                        id("dup"),
                        id("canonical"),
                    );
                }
            }
        }
        panic!("no mark for {member}: {plan}")
    };
    let (raced_unit, raced_dup, raced_canonical) = mark_of(pump);
    let (calm_unit, calm_dup, calm_canonical) = mark_of(roof);
    assert_ne!(raced_unit, calm_unit, "two units: {plan}");

    // The retirement, in flight: the row is updated and the transaction open.
    let mut retire = pool.begin().await.expect("begin");
    let retire_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *retire)
        .await
        .expect("pid");
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
    )
    .bind(raced_canonical)
    .execute(&mut *retire)
    .await
    .expect("retire the canonical");

    let done = AtomicBool::new(false);
    let apply = async {
        let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
        done.store(true, Ordering::SeqCst);
        out
    };
    // Commit the retirement once apply has finished, or is waiting on it.
    let race = async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if done.load(Ordering::SeqCst) {
                break;
            }
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(retire_pid)
            .fetch_one(&pool)
            .await
            .expect("blocked backends");
            if waiting > 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "apply neither finished nor waited on the in-flight retirement"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        retire.commit().await.expect("commit the retirement");
    };
    let (out, ()) = tokio::join!(apply, race);

    let raced = result_for(&out, &raced_unit);
    assert_eq!(raced["ok"], false, "{out}");
    assert_eq!(raced["code"], "MARK_REFUSED", "{out}");
    assert!(
        raced["error"]
            .as_str()
            .is_some_and(|e| e.contains("no longer current")),
        "{out}"
    );
    assert!(!is_marked_onto(&pool, raced_dup, raced_canonical).await);
    assert_eq!(identity_edges(&pool, raced_dup).await, 0, "no chain built");
    assert!(
        snapshot(&pool, &[raced_dup]).await[&raced_dup].is_current,
        "the raced duplicate stays current"
    );

    assert_eq!(result_for(&out, &calm_unit)["ok"], true, "{out}");
    assert!(is_marked_onto(&pool, calm_dup, calm_canonical).await);
}

/// The plan is a prediction and takes no row lock on a canonical: with a
/// write to the canonical in flight (uncommitted), `plan_label_dedup` returns
/// promptly and predicts from the committed state (the canonical still
/// current, the unit applies), instead of queueing behind that write or
/// holding a lock that would block it. Only apply locks the canonical, on the
/// unit's own transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn the_plan_neither_waits_on_nor_locks_a_canonical_being_written(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let pump = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let before = plan_ok(&server, &viewer, p.clone(), None).await;
    let (unit, canonical) = unit_writes(&before)
        .iter()
        .find_map(|u| {
            u["marks"].as_array().and_then(|ms| {
                ms.iter()
                    .find(|m| m["dup"] == pump.to_string() || m["canonical"] == pump.to_string())
                    .map(|m| {
                        (
                            u["unit"].as_str().expect("unit").to_string(),
                            m["canonical"]
                                .as_str()
                                .expect("canonical")
                                .parse::<Uuid>()
                                .expect("uuid"),
                        )
                    })
            })
        })
        .unwrap_or_else(|| panic!("no mark for the pump family: {before}"));
    assert_eq!(unit_check(&before, &unit)["applies"], true, "{before}");

    // A write to the canonical, in flight: the row is updated, not committed.
    let mut writer = pool.begin().await.expect("begin");
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
    )
    .bind(canonical)
    .execute(&mut *writer)
    .await
    .expect("write the canonical");

    let during = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        plan_ok(&server, &viewer, p.clone(), None),
    )
    .await
    .expect("the plan waited on an uncommitted write to a canonical: it took a row lock");
    assert_eq!(
        unit_check(&during, &unit)["applies"],
        true,
        "the prediction reads the committed state: {during}"
    );
    writer.rollback().await.expect("rollback the write");
}

/// The index view reads through the caller's viewer: a stranger asking for a
/// group-private canonical gets it in `missing`, and a public canonical's
/// group-private duplicate is not returned to it (a member gets both).
#[sqlx::test(migrations = "../../migrations")]
async fn the_index_view_is_the_callers_view(pool: PgPool) {
    let server = superuser_server(&pool, config(None, None, 5000)).await;
    let (owner, owner_auth, owner_viewer) = seed_caller(&pool, &["claims:read"]).await;
    let group = personal_group_of(&pool, owner).await;
    let (_, stranger_auth, stranger_viewer) = seed_caller(&pool, &["claims:read"]).await;
    let public_canonical = seed(
        &pool,
        owner,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let private_dup = seed(
        &pool,
        owner,
        group,
        "group",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let private_canonical = seed(
        &pool,
        owner,
        group,
        "group",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        epigraph_core::ClaimId::from_uuid(private_dup),
        epigraph_core::ClaimId::from_uuid(public_canonical),
        &epigraph_db::DuplicateProvenance::new("test", "strong_id"),
    )
    .await
    .expect("mark");
    drop(conn);
    let ask = |viewer: Viewer, auth: epigraph_auth::AuthContext| {
        let server = &server;
        async move {
            first_text(
                &label_dedup_index_view(
                    server,
                    &viewer,
                    serde_json::from_value::<LabelDedupIndexViewParams>(json!({
                        "claim_ids": [public_canonical.to_string(), private_canonical.to_string()]
                    }))
                    .expect("params"),
                    Some(&auth),
                )
                .await
                .expect("index view"),
            )
        }
    };
    let theirs = ask(stranger_viewer, stranger_auth).await;
    assert_eq!(
        theirs["missing"],
        json!([private_canonical.to_string()]),
        "{theirs}"
    );
    assert_eq!(theirs["views"][0]["duplicates"], json!([]), "{theirs}");
    let mine = ask(owner_viewer, owner_auth).await;
    assert_eq!(mine["missing"], json!([]), "{mine}");
    assert_eq!(
        mine["views"][0]["duplicates"][0]["id"],
        private_dup.to_string(),
        "{mine}"
    );
}

/// A chain across two applies: the first marks `b` onto `a`, the second marks
/// `a` onto a newer `c`. Reverting the first alone is refused before anything
/// is written (`b`'s canonical is itself marked: un-mark it first). One revert
/// of both applies, in apply order, un-marks newest first (`a`, then `b`) and
/// restores everything.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_of_marks_reverts_newest_first(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server_with_maintenance(&pool, config(Some(&root), None, 5000)).await;
    let a = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let b = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let mut ids = vec![a, b];
    let before_first = snapshot(&pool, &ids).await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let first = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert!(is_marked_onto(&pool, b, a).await, "{first}");

    let c = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-10-10T00:00:00Z",
    )
    .await;
    ids.push(c);
    let mut before = before_first.clone();
    before.extend(snapshot(&pool, &[c]).await);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let second = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert!(is_marked_onto(&pool, a, c).await, "{second}");
    let after = snapshot(&pool, &ids).await;

    let err = revert_label_dedup(&server, &viewer, revert_params(&first), None)
        .await
        .expect_err("b's canonical is itself marked");
    assert_eq!(code(&err), "UNMARK_REFUSED", "{err:?}");
    assert!(
        err.message.contains(&format!("un-mark {a} first")),
        "{}",
        err.message
    );
    assert_eq!(snapshot(&pool, &ids).await, after, "nothing written");

    let both = |field: &str| {
        let mut v = first[field].as_array().cloned().unwrap_or_default();
        v.extend(second[field].as_array().cloned().unwrap_or_default());
        Value::Array(v)
    };
    let params: RevertLabelDedupParams = serde_json::from_value(json!({
        "applied_units": both("applied_units"),
        "applied_marks": both("applied_marks"),
    }))
    .expect("params");
    let reverted = first_text(
        &revert_label_dedup(&server, &viewer, params, None)
            .await
            .expect("revert both"),
    );
    assert_eq!(reverted["status"], "reverted", "{reverted}");
    let unmarked: Vec<Value> = reverted["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .filter(|st| st["step"] == "unmark")
        .map(|st| st["claim_id"].clone())
        .collect();
    assert_eq!(
        unmarked,
        vec![json!(a.to_string()), json!(b.to_string())],
        "{reverted}"
    );
    assert_eq!(snapshot(&pool, &ids).await, before, "everything restored");
}

/// A label dedup whose canonical is SUPERSEDED after the apply (by the
/// supersede act, edges carried on) is still reverted (operator ruling R-11):
/// the revert's preflight takes the un-mark gate's chain verdict instead of
/// refusing a retired canonical, and the un-mark restores the duplicate
/// against the canonical's replacement. (A canonical that is itself a MARKED
/// duplicate is still refused: `a_chain_of_marks_reverts_newest_first`.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_after_the_canonical_was_superseded_restores_against_its_replacement(
    pool: PgPool,
) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server_with_maintenance(&pool, config(Some(&root), None, 5000)).await;
    let a = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let b = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert!(is_marked_onto(&pool, b, a).await, "{out}");

    let mut conn = pool.acquire().await.expect("acquire");
    // The acting agent the act records (backlog 73085534): this
    // fixture acts as the claim's own author.
    let supersede_actor: uuid::Uuid =
        sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
            .bind(a)
            .fetch_one(&mut *conn)
            .await
            .expect("the superseded claim's author");
    let (replacement, _) = epigraph_db::ClaimRepository::supersede_act_conn(
        &mut conn,
        None,
        epigraph_core::ClaimId::from_uuid(a),
        &format!("{PUMP_A} (revised)"),
        epigraph_core::TruthValue::clamped(0.5),
        "revision",
        epigraph_db::SupersedeActor::new(
            supersede_actor,
            epigraph_db::SupersedeTool::SupersedeClaim,
        ),
    )
    .await
    .expect("supersede the canonical");
    epigraph_db::ClaimRepository::migrate_superseded_edges_conn(&mut conn, a, replacement)
        .await
        .expect("edge migration");
    drop(conn);

    let reverted = first_text(
        &revert_label_dedup(&server, &viewer, revert_params(&out), None)
            .await
            .expect("the revert follows the canonical's supersession"),
    );
    assert_eq!(reverted["status"], "reverted", "{reverted}");
    let unmark = reverted["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .find(|st| st["step"] == "unmark")
        .cloned()
        .expect("an unmark step");
    assert_eq!(unmark["claim_id"], json!(b.to_string()), "{reverted}");
    assert_eq!(
        unmark["result"]["current_canonical_id"],
        json!(replacement),
        "restored against the replacement: {reverted}"
    );
    let (is_current, supersedes): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(b)
            .fetch_one(&pool)
            .await
            .expect("b");
    assert_eq!((is_current, supersedes), (true, None), "b is current again");
}

/// A mark made on a server without the administrative connection is
/// deferred; the un-mark on a server that has it still reverts it (the open
/// deferral is retired with it).
#[sqlx::test(migrations = "../../migrations")]
async fn a_deferred_mark_is_reverted_from_a_server_with_the_admin_connection(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (deferring, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (admin, admin_agent, _, _) =
        app_role_server_with_maintenance(&pool, config(Some(&root), None, 5000)).await;
    assert_eq!(admin_agent, agent, "precondition: one server agent");
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[survivor, loser]).await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&deferring, &viewer, p.clone(), None).await;
    let out = apply_ok(
        &deferring,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        None,
    )
    .await;
    assert_eq!(
        out["applied_marks"][0]["cascade"]["status"], "deferred",
        "{out}"
    );
    assert!(is_marked_onto(&pool, loser, survivor).await);

    let reverted = first_text(
        &revert_label_dedup(&admin, &viewer, revert_params(&out), None)
            .await
            .expect("revert"),
    );
    assert_eq!(reverted["status"], "reverted", "{reverted}");
    assert_eq!(snapshot(&pool, &[survivor, loser]).await, before);
}

/// A revert un-marks only the mark it made: a duplicate un-marked and marked
/// AGAIN onto the same canonical since (a new identity edge) is refused
/// (`UNMARK_REFUSED`) before anything is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_never_unmarks_a_later_mark_onto_the_same_canonical(pool: PgPool) {
    use epigraph_mcp::tools::supersede::{mark_duplicate, unmark_duplicate};
    use epigraph_mcp::types::{MarkDuplicateParams, UnmarkDuplicateParams};
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server_with_maintenance(&pool, config(Some(&root), None, 5000)).await;
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    unmark_duplicate(
        &server,
        &viewer,
        UnmarkDuplicateParams {
            claim_id: loser.to_string(),
        },
        None,
    )
    .await
    .expect("un-mark by hand");
    mark_duplicate(
        &server,
        &viewer,
        MarkDuplicateParams {
            claim_id: loser.to_string(),
            canonical_id: survivor.to_string(),
            reason: Some("a human's own ruling".into()),
        },
        None,
    )
    .await
    .expect("re-mark by hand");
    let after = snapshot(&pool, &[survivor, loser]).await;
    let err = revert_label_dedup(&server, &viewer, revert_params(&out), None)
        .await
        .expect_err("the live mark is not the apply's");
    assert_eq!(code(&err), "UNMARK_REFUSED", "{err:?}");
    assert!(err.message.contains("identity edge"), "{}", err.message);
    assert_eq!(snapshot(&pool, &[survivor, loser]).await, after);
    assert!(is_marked_onto(&pool, loser, survivor).await);
}

/// A2 and A3 (decisions D2, D3), on an application-role server over stdio.
/// A cluster's loser is MARKED: it keeps its labels, the family label
/// included, yet leaves the index read (`current_only`), so the family
/// re-plans with nothing to do. Its later deadline stays on its own claim: no
/// `-carried:` value label is written anywhere, `label_dedup_index_view`
/// returns it under the canonical, and the close-out pass reads it there. The
/// canonical is past its OWN deadline, yet is not closed while its
/// duplicate's deadline is still ahead. Control: an unrelated past-due claim
/// is closed by the same plan.
#[sqlx::test(migrations = "../../migrations")]
async fn a_marked_duplicate_leaves_the_index_and_its_deadline_is_read_through_the_canonical(
    pool: PgPool,
) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    // The survivor (newer) is due BEFORE the plan's as_of; its duplicate is
    // due after it.
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        "Pump station rehab | Acme Water Authority | due: 2026-10-01 | ref ACME-123456",
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let fence = seed(
        &pool,
        agent,
        group,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    // A second canonical, past its own deadline AND its duplicate's: closed,
    // on the later of the two, so the arm above is not "skip any canonical
    // with duplicates".
    let gate_new = seed(
        &pool,
        agent,
        group,
        "public",
        "Gate motor swap | Acme Parks Office | due: 2026-09-03 | ref ACME-555002",
        &[FAMILY],
        "2026-09-04T00:00:00Z",
    )
    .await;
    let gate_old = seed(
        &pool,
        agent,
        group,
        "public",
        "Gate motor swap works | Acme Parks Office | due: 2026-09-20 | ref ACME-555002",
        &[FAMILY],
        "2026-08-04T00:00:00Z",
    )
    .await;
    let loser_before = labels_of(&pool, loser).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(out["counts"]["failed"], 0, "{out}");
    assert!(is_marked_onto(&pool, loser, survivor).await, "{out}");
    assert!(is_marked_onto(&pool, gate_old, gate_new).await, "{out}");
    assert_eq!(
        labels_of(&pool, loser).await,
        loser_before,
        "no loser label write"
    );
    assert_eq!(
        labels_of(&pool, survivor).await,
        sorted(s(&[FAMILY, RUN_TAG, "also-id:ACME777001"])),
        "the survivor gets the run tag and the carried id, no carried value"
    );
    assert_eq!(
        out["applied_marks"][0]["cascade"]["status"], "deferred",
        "no administrative connection: the cascade is deferred: {out}"
    );

    // The index read drops the duplicate: nothing left to dedup.
    let again = plan_ok(&server, &viewer, p, None).await;
    assert!(unit_writes(&again).is_empty(), "{again}");
    assert_eq!(again["coverage"]["members"], 3, "{again}");

    // The duplicate is read through its canonical.
    let view = first_text(
        &label_dedup_index_view(
            &server,
            &viewer,
            serde_json::from_value::<LabelDedupIndexViewParams>(
                json!({"claim_ids": [survivor.to_string()]}),
            )
            .expect("params"),
            None,
        )
        .await
        .expect("index view"),
    );
    let dups = view["views"][0]["duplicates"]
        .as_array()
        .expect("duplicates");
    assert_eq!(
        view["views"][0]["canonical"]["id"],
        survivor.to_string(),
        "{view}"
    );
    assert_eq!(dups.len(), 1, "{view}");
    assert_eq!(dups[0]["id"], loser.to_string(), "{view}");
    assert!(
        dups[0]["content"]
            .as_str()
            .is_some_and(|c| c.contains("due: 2026-12-05")),
        "{view}"
    );
    assert_eq!(view["truncated"], false, "{view}");

    // Close-out reads the duplicate's later deadline.
    let closeout = plan_ok(
        &server,
        &viewer,
        plan_params_path("profile.json", &profile_hash(&bytes), &["closeout"]),
        None,
    )
    .await;
    let past_due: Vec<String> = closeout["past_due"]
        .as_array()
        .expect("past_due")
        .iter()
        .map(|d| d["id"].as_str().expect("id").to_string())
        .collect();
    assert!(past_due.contains(&fence.to_string()), "control: {closeout}");
    assert!(
        !past_due.contains(&survivor.to_string()),
        "the canonical's duplicate is still due: {closeout}"
    );
    let gate = closeout["past_due"]
        .as_array()
        .expect("past_due")
        .iter()
        .find(|d| d["id"] == gate_new.to_string())
        .unwrap_or_else(|| panic!("the gate canonical is past due: {closeout}"));
    assert_eq!(
        gate["due"], "2026-09-20",
        "the later of the two dates: {closeout}"
    );
}

// ── Probe ───────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn probe_matches_a_live_member_and_refuses_a_truncated_index(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let member = seed(
        &pool,
        agent,
        group,
        "group",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;

    let params = |max: Option<i64>| ProbeLabelDedupParams {
        profile_path: Some("profile.json".into()),
        profile_json: None,
        profile_claim_id: None,
        profile_hash: profile_hash(&bytes),
        candidates: vec![
            LabelDedupCandidateParam {
                key: "same".into(),
                content: PUMP_C.into(),
                labels: s(&[FAMILY]),
            },
            LabelDedupCandidateParam {
                key: "fresh".into(),
                content:
                    "Bridge deck coating | Acme Roads Unit | due: 2026-12-01 | ref ACME-990001"
                        .into(),
                labels: s(&[FAMILY]),
            },
        ],
        include_closed_signals: false,
        max_claims: max,
    };
    let out = first_text(
        &probe_label_dedup(&server, &viewer, params(None), None)
            .await
            .expect("probe"),
    );
    let verdict = |key: &str| {
        out["verdicts"]
            .as_array()
            .expect("verdicts")
            .iter()
            .find(|v| v["key"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("no verdict for {key}: {out}"))
    };
    assert_eq!(verdict("same")["verdict"], "match", "{out}");
    assert_eq!(
        verdict("same")["matched_id"],
        member.to_string(),
        "a private member, read stamped: {out}"
    );
    assert_eq!(verdict("fresh")["verdict"], "new", "{out}");

    let err = probe_label_dedup(&server, &viewer, params(Some(1)), None)
        .await
        .expect_err("a truncated index is refused, never answered new");
    assert_eq!(code(&err), "TRUNCATED", "{err:?}");
}

/// Another author's PUBLIC claim carrying the family label is a member the
/// caller can read, but it cannot answer `match` for the caller: a generator
/// would skip filing its own item on a claim it neither owns nor can merge.
/// The verdict is `review` and keeps `matched_id` for the human. Control: a
/// candidate matching the caller's own member is still `match`.
#[sqlx::test(migrations = "../../migrations")]
async fn probe_answers_review_not_match_for_another_authors_member(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-public").await;
    let foreign = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let mine = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;

    let out = first_text(
        &probe_label_dedup(
            &server,
            &viewer,
            ProbeLabelDedupParams {
                profile_path: Some("profile.json".into()),
                profile_json: None,
                profile_claim_id: None,
                profile_hash: profile_hash(&bytes),
                candidates: vec![
                    LabelDedupCandidateParam {
                        key: "foreign".into(),
                        content: PUMP_C.into(),
                        labels: s(&[FAMILY]),
                    },
                    LabelDedupCandidateParam {
                        key: "mine".into(),
                        content: "Library roof survey works | Acme Library Board | due: \
                                  2026-12-20 | ref ACME-888001"
                            .into(),
                        labels: s(&[FAMILY]),
                    },
                ],
                include_closed_signals: false,
                max_claims: None,
            },
            None,
        )
        .await
        .expect("probe"),
    );
    let verdict = |key: &str| {
        out["verdicts"]
            .as_array()
            .expect("verdicts")
            .iter()
            .find(|v| v["key"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("no verdict for {key}: {out}"))
    };
    assert_eq!(
        verdict("foreign")["verdict"],
        "review",
        "a foreign member never answers match: {out}"
    );
    assert_eq!(
        verdict("foreign")["matched_id"],
        foreign.to_string(),
        "the human still sees which claim it resembles: {out}"
    );
    assert_eq!(verdict("mine")["verdict"], "match", "control: {out}");
    assert_eq!(verdict("mine")["matched_id"], mine.to_string(), "{out}");
}

/// The profile's own closed label is a retirement label and takes the same
/// gate as `resolved`: a WRITER of the claim's owner group, whoever authored
/// it (ownership P1). On the application role over stdio: the server's own
/// past-due claim closes (control), and so does a stranger-authored one in
/// the server agent's own group; a stranger's in the stranger's own group
/// fails its unit (`TARGET_NOT_OWNED`) and keeps its labels.
#[sqlx::test(migrations = "../../migrations")]
async fn the_profiles_closed_label_takes_the_retirement_gate(pool: PgPool) {
    let mut v = profile_value();
    v["closed_label"] = json!("done");
    v["closeout"] = json!({"date_field": "deadline", "add": ["done", "{run_tag}"]});
    let bytes = serde_json::to_vec(&v).expect("profile");
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-closer").await;
    let teammates = seed(
        &pool,
        stranger,
        group,
        "public",
        "Shed door repair | Acme Parks Office | due: 2026-09-05 | ref ACME-555003",
        &[FAMILY],
        "2026-07-03T00:00:00Z",
    )
    .await;
    let mine = seed(
        &pool,
        agent,
        group,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        GATE,
        &[FAMILY],
        "2026-07-02T00:00:00Z",
    )
    .await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), &["closeout"]);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    assert_eq!(plan["past_due"].as_array().map(Vec::len), Some(3), "{plan}");
    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(
        result_for(&out, &format!("closeout:{mine}"))["ok"],
        true,
        "{out}"
    );
    assert_eq!(
        result_for(&out, &format!("closeout:{teammates}"))["ok"],
        true,
        "authorship does not gate the closed label: {out}"
    );
    let refused = result_for(&out, &format!("closeout:{theirs}"));
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(refused["code"], "TARGET_NOT_OWNED", "{out}");
    for closed in [mine, teammates] {
        assert!(labels_of(&pool, closed).await.contains(&"done".to_string()));
    }
    assert!(!labels_of(&pool, theirs).await.contains(&"done".to_string()));
}

// ── Cluster ownership ───────────────────────────────────────────────────────
//
// A cluster unit retires its losers toward its survivor, so every member of
// it, survivor included, must be controlled by the write identity (a writer
// of its owner group, or an admin over HTTP), whatever the transport and
// whether or not the member itself is written, and all of them must be ONE
// owner (one owner group). Row security alone does not decide the second:
// some foreign claims below sit in groups the write identity can write, or
// are never written at all.

/// How the foreign claim joins the caller's cluster.
#[derive(Debug, Clone, Copy)]
enum Join {
    /// It shares the strong id.
    SharedId,
    /// A revision label naming the other claim, across a conflicting strong id.
    RevisionLabel,
}

fn profile_for(join: Join) -> Value {
    let mut v = profile_value();
    if matches!(join, Join::RevisionLabel) {
        v["revision_label_prefix"] = json!("revises:");
    }
    v
}

/// On an application-role server over stdio: the caller's survivor, a loser
/// authored by a stranger and owned by ANOTHER GROUP (the stranger's), which
/// the server agent also writes (so row security admits the write and only
/// the application's owner rule can refuse it), and, as the control, a second
/// cluster whose members are all in the agent's own group. The cross-owner
/// cluster is refused with nothing written and was predicted by `unit_check`;
/// the one-owner cluster applies. A claim's owner is its owner GROUP
/// (ownership P1), so the loser's author is not what refuses it: a stranger's
/// claim in the agent's own group would be one owner with the survivor
/// (`two_authors_in_one_owner_group_are_one_owner_*`). Under both signers: no
/// arm depends on whether this server declared one.
async fn a_cross_group_cluster_is_refused_on_stdio(pool: PgPool, signer: Signer, join: Join) {
    let bytes = serde_json::to_vec(&profile_for(join)).expect("profile");
    let root = profile_root(&bytes);
    let (server, agent, group, _) =
        app_role_server_with_signer(&pool, config(Some(&root), None, 5000), signer).await;
    let (stranger, other_group) =
        fixture::seed_agent_with_group(&pool, "item-foreign-author").await;
    add_raw_writer(&pool, other_group, agent).await;
    // Resolved after the membership, so the agent's stamp writes both groups.
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let mut cluster_ids = vec![survivor];
    let foreign = match join {
        Join::SharedId => {
            cluster_ids.push(
                seed(
                    &pool,
                    agent,
                    group,
                    "public",
                    PUMP_B,
                    &[FAMILY],
                    "2026-09-01T00:00:00Z",
                )
                .await,
            );
            seed(
                &pool,
                stranger,
                other_group,
                "public",
                PUMP_C,
                &[FAMILY],
                "2026-08-01T00:00:00Z",
            )
            .await
        }
        Join::RevisionLabel => {
            let label = format!("revises:{survivor}");
            seed(
                &pool,
                stranger,
                other_group,
                "public",
                PUMP_REVISED,
                &[FAMILY, &label],
                "2026-08-01T00:00:00Z",
            )
            .await
        }
    };
    cluster_ids.push(foreign);
    let roof_old = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let roof_new = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF_B,
        &[FAMILY],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &cluster_ids).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    // Precondition: the foreign claim is a loser of the caller's cluster.
    let cluster = plan["clusters"]
        .as_array()
        .expect("clusters")
        .iter()
        .find(|c| c["survivor"] == survivor.to_string())
        .unwrap_or_else(|| panic!("no cluster for the survivor: {plan}"));
    let member = cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|m| m["id"] == foreign.to_string())
        .unwrap_or_else(|| panic!("the foreign claim is not in the cluster: {plan}"));
    if matches!(join, Join::RevisionLabel) {
        assert_eq!(member["tier"], "revision_label", "{plan}");
    }

    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    let unit = format!("cluster:{survivor}");
    let refused = result_for(&out, &unit);
    assert_eq!(
        refused["ok"], false,
        "a cluster joining another group's claim must not apply ({signer:?}, {join:?}): {out}"
    );
    assert_eq!(
        snapshot(&pool, &cluster_ids).await,
        before,
        "nothing of the unit lands, the foreign claim least of all"
    );
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("CROSS_OWNER_MEMBER")),
        "{out}"
    );
    let check = unit_check(&plan, &unit);
    assert_eq!(check["applies"], false, "predicted: {plan}");
    assert_eq!(check["review"], true, "predicted: {plan}");
    assert!(
        !names_foreign_member(check, foreign),
        "PREMISE: the agent writes the loser's group, so only the owner rule refuses: {plan}"
    );

    assert!(in_review(&out, &unit), "{out}");

    // Control: the one-owner cluster in the same apply commits.
    let control = format!("cluster:{roof_new}");
    assert_eq!(result_for(&out, &control)["ok"], true, "{out}");
    assert!(
        is_marked_onto(&pool, roof_old, roof_new).await,
        "the control cluster applied"
    );
    assert_eq!(unit_check(&plan, &control)["applies"], true, "{plan}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cross_group_cluster_joined_by_a_shared_id_is_refused_under_a_declared_signer(
    pool: PgPool,
) {
    a_cross_group_cluster_is_refused_on_stdio(pool, Signer::Declared, Join::SharedId).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cross_group_cluster_joined_by_a_revision_label_is_refused_under_a_declared_signer(
    pool: PgPool,
) {
    a_cross_group_cluster_is_refused_on_stdio(pool, Signer::Declared, Join::RevisionLabel).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cross_group_cluster_joined_by_a_shared_id_is_refused_under_a_generated_signer(
    pool: PgPool,
) {
    a_cross_group_cluster_is_refused_on_stdio(pool, Signer::Generated, Join::SharedId).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cross_group_cluster_joined_by_a_revision_label_is_refused_under_a_generated_signer(
    pool: PgPool,
) {
    a_cross_group_cluster_is_refused_on_stdio(pool, Signer::Generated, Join::RevisionLabel).await;
}

/// Over HTTP: a stranger files a NEWER public claim that joins the caller's
/// family, so it ranks survivor. With `merge.survivor_add` empty and nothing
/// to carry, the survivor has no write of its own: every write of the unit
/// targets the caller's claims, which the caller owns, so no per-write gate
/// sees the stranger. The unit must still refuse, because its survivor is
/// not the caller's, and leave the caller's labels byte-identical.
async fn a_foreign_survivor_never_absorbs_the_callers_claims(pool: PgPool, join: Join) {
    let mut v = profile_for(join);
    v["merge"]["survivor_add"] = json!([]);
    if matches!(join, Join::RevisionLabel) {
        // The stranger's claim carries none of the caller's ids, so nothing
        // may be carried onto it either.
        v["merge"]["carry_ids"] = json!(false);
    }
    let bytes = serde_json::to_vec(&v).expect("profile");
    // The application role: the member check is a membership answer, and on
    // a superuser harness every session controls every group.
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-newer").await;

    let a = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let mut mine = vec![a];
    let theirs = match join {
        // Every id and the latest date already on the stranger's claim.
        Join::SharedId => {
            mine.push(
                seed(
                    &pool,
                    caller,
                    caller_group,
                    "public",
                    PUMP_C,
                    &[FAMILY],
                    "2026-08-01T00:00:00Z",
                )
                .await,
            );
            seed(
                &pool,
                stranger,
                stranger_group,
                "public",
                PUMP_B,
                &[FAMILY],
                "2026-10-01T00:00:00Z",
            )
            .await
        }
        // A one-sided revision label on the stranger's own claim, across a
        // conflicting strong id.
        Join::RevisionLabel => {
            let label = format!("revises:{a}");
            seed(
                &pool,
                stranger,
                stranger_group,
                "public",
                PUMP_REVISED,
                &[FAMILY, &label],
                "2026-10-01T00:00:00Z",
            )
            .await
        }
    };
    let before = snapshot(&pool, &mine).await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    // Preconditions: the stranger's claim is the survivor, the unit writes no
    // label at all, and it would mark the caller's claims onto the stranger's.
    assert_eq!(
        plan["clusters"][0]["survivor"],
        theirs.to_string(),
        "{plan}"
    );
    let unit = format!("cluster:{theirs}");
    let writes = unit_writes(&plan)
        .into_iter()
        .find(|u| u["unit"] == unit)
        .unwrap_or_else(|| panic!("no write unit {unit}: {plan}"));
    assert_eq!(writes["writes"], json!([]), "{plan}");
    assert!(
        unit_marks(&plan, &unit)
            .iter()
            .any(|m| m["dup"] == a.to_string() && m["canonical"] == theirs.to_string()),
        "{plan}"
    );

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    let refused = result_for(&out, &unit);
    assert_eq!(
        refused["ok"], false,
        "the caller's claims are never retired toward a stranger's ({join:?}): {out}"
    );
    assert_eq!(
        snapshot(&pool, &mine).await,
        before,
        "the caller's claims are unmarked and byte-identical"
    );
    assert!(in_review(&out, &unit), "{out}");
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("CROSS_OWNER_MEMBER")),
        "{out}"
    );
    let check = unit_check(&plan, &unit);
    assert_eq!(check["applies"], false, "predicted: {plan}");
    assert!(names_foreign_member(check, theirs), "{plan}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_foreign_survivor_with_no_write_of_its_own_is_refused_over_http(pool: PgPool) {
    a_foreign_survivor_never_absorbs_the_callers_claims(pool, Join::SharedId).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_one_sided_revision_label_cannot_make_a_stranger_the_survivor(pool: PgPool) {
    a_foreign_survivor_never_absorbs_the_callers_claims(pool, Join::RevisionLabel).await;
}

/// On an application-role server over stdio, every member AUTHORED by the
/// agent: the survivor and one loser in the agent's group, the other loser in
/// a stranger's group the agent can read (public) but not write. Before
/// ownership P1 the gate counted authorship, admitted the unit, and the
/// database refused the second mark mid-unit, rolling back the first. A
/// claim's owner is now its owner GROUP, so the member check (the same
/// membership answer the database's write predicate gives) refuses the unit
/// first: `CROSS_OWNER_MEMBER`, `review`, no mark ever lands, the owned
/// loser's included, and a later close-out unit still commits. (A database
/// refusal after a landed mark is no longer reachable through a member: the
/// gate and row security now agree on who writes a claim.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_the_database_would_refuse_is_refused_before_any_mark_on_stdio(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (_stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-host").await;
    // The owned loser's mark comes first (a unit marks in loser id order), so
    // the database's refusal of the second must roll back one that landed.
    let mut loser_ids = [Uuid::new_v4(), Uuid::new_v4()];
    loser_ids.sort();
    let survivor = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let owned_loser = seed_id(
        &pool,
        loser_ids[0],
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let elsewhere = seed_id(
        &pool,
        loser_ids[1],
        agent,
        stranger_group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let fence = seed(
        &pool,
        agent,
        group,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let cluster_ids = [survivor, owned_loser, elsewhere];
    let before = snapshot(&pool, &cluster_ids).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), ALL);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let unit = format!("cluster:{survivor}");
    let marks: Vec<Value> = unit_marks(&plan, &unit);
    assert_eq!(
        marks.iter().map(|m| m["dup"].clone()).collect::<Vec<_>>(),
        vec![json!(owned_loser.to_string()), json!(elsewhere.to_string())],
        "precondition: the owned loser is marked before the refused one: {plan}"
    );
    let check = unit_check(&plan, &unit);
    assert_eq!(
        mark_check(check, elsewhere)["may_mark"],
        false,
        "predicted: {plan}"
    );
    assert_eq!(mark_check(check, owned_loser)["may_mark"], true, "{plan}");
    assert_eq!(check["applies"], false, "{plan}");
    assert!(names_foreign_member(check, elsewhere), "{plan}");
    assert_eq!(check["review"], true, "two owner groups: {plan}");

    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    let refused = result_for(&out, &unit);
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(
        snapshot(&pool, &cluster_ids).await,
        before,
        "nothing of the unit landed, the owned loser included"
    );
    assert_eq!(identity_edges(&pool, owned_loser).await, 0);
    // Refused by the owner rule before any mark, not by the act.
    assert_eq!(refused["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert_eq!(identity_edges(&pool, elsewhere).await, 0);
    assert!(in_review(&out, &unit), "a cross-owner refusal: {out}");
    assert_eq!(
        result_for(&out, &format!("closeout:{fence}"))["ok"],
        true,
        "{out}"
    );
    assert!(labels_of(&pool, fence)
        .await
        .contains(&"resolved".to_string()));
    assert_eq!(out["counts"]["failed"], 1, "{out}");
}

// ── The engine's member bound ───────────────────────────────────────────────

/// A family larger than the engine's pairwise bound but within `max_claims`
/// reads untruncated, then cannot be planned. Apply reports that as a
/// `refused` status (code RESOURCE_CAP, nothing written), like TRUNCATED and
/// PLAN_DRIFT, so a barrier that reads `status` sees a refusal and not a tool
/// failure. Plan itself still answers with the refusal code.
#[sqlx::test(migrations = "../../migrations")]
async fn a_family_over_the_engine_bound_is_a_refused_apply_not_a_tool_error(pool: PgPool) {
    let bytes = profile_bytes();
    let server = superuser_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, caller).await;
    let members = epigraph_engine::label_dedup::MAX_DEDUP_FAMILY_MEMBERS + 1;
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             labels, visibility, owner_group_id, created_at) \
         SELECT gen_random_uuid(), \
                format('Item %s | Acme Unit %s | due: 2026-12-01 | ref ACME-%s', g, g, 100000 + g), \
                sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 0.6, $1, true, \
                ARRAY[$2]::text[], 'public', $3, now() - g * interval '1 minute' \
           FROM generate_series(1, $4::int) AS g",
    )
    .bind(caller)
    .bind(FAMILY)
    .bind(group)
    .bind(i32::try_from(members).expect("bound fits i32"))
    .execute(&pool)
    .await
    .expect("seed a large family");

    let p = plan_params_json(&bytes, DEDUP);
    let err = plan_label_dedup(&server, &viewer, p.clone(), Some(&auth))
        .await
        .expect_err("the planner refuses the family");
    assert_eq!(code(&err), "RESOURCE_CAP", "{err:?}");

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &"0".repeat(64)),
        Some(&auth),
    )
    .await;
    assert_eq!(out["status"], "refused", "{out}");
    assert_eq!(out["refusal"]["code"], "RESOURCE_CAP", "{out}");
    let written: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE agent_id = $1 AND NOT ($2 = ANY(labels))",
    )
    .bind(caller)
    .bind(FAMILY)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(written, 0, "nothing written");
}

// ── A revision label never steers an admin apply across owners ─────────────

/// ROOF's item under a different strong id: it joins ROOF only through a
/// revision label.
const ROOF_REVISED: &str =
    "Library roof survey | Acme Library Board | due: 2026-12-20 | ref ACME-888999";

/// Over HTTP with `claims:admin`, on an application-role server: the caller
/// labels ITS OWN claim `revises:<another owner's claim>` across a
/// conflicting strong id and applies. The admin grant makes every member
/// "owned", so ownership alone admits the unit; but a revision label is one
/// owner's assertion and cannot decide a merge into another owner's claim.
/// The unit must fail with `CROSS_OWNER_MEMBER`, predicted by `unit_check`,
/// and the other owner's claim must stay byte-identical, as the survivor
/// (`a_newer = false`) or as the loser. Control: a revision-label cluster
/// whose members are all the caller's own applies in the same call.
async fn a_revision_label_never_steers_an_admin_apply_across_owners(pool: PgPool, a_newer: bool) {
    let bytes = serde_json::to_vec(&profile_for(Join::RevisionLabel)).expect("profile");
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write", "claims:admin"]).await;
    // A LIVE grant, so the audited admin path would write the other owner's
    // group: only the revision-label rule can refuse the unit.
    seed_admin_grant(&pool, &auth).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "item-other-owner").await;

    let (a_at, b_at) = if a_newer {
        ("2026-10-01T00:00:00Z", "2026-08-01T00:00:00Z")
    } else {
        ("2026-08-01T00:00:00Z", "2026-10-01T00:00:00Z")
    };
    let b = seed(&pool, other, other_group, "public", PUMP_A, &[FAMILY], b_at).await;
    let a = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_REVISED,
        &[FAMILY, &format!("revises:{b}")],
        a_at,
    )
    .await;
    let roof = seed(
        &pool,
        caller,
        caller_group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let roof_revised = seed(
        &pool,
        caller,
        caller_group,
        "public",
        ROOF_REVISED,
        &[FAMILY, &format!("revises:{roof}")],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[a, b]).await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    // Preconditions: the revision label formed the cross-owner cluster, and
    // the admin grant owns every member, so ownership alone would admit it.
    let (survivor, loser) = if a_newer { (a, b) } else { (b, a) };
    let unit = format!("cluster:{survivor}");
    let cluster = plan["clusters"]
        .as_array()
        .expect("clusters")
        .iter()
        .find(|c| c["survivor"] == survivor.to_string())
        .unwrap_or_else(|| panic!("no cluster for {survivor}: {plan}"));
    let member = cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|m| m["id"] == loser.to_string())
        .unwrap_or_else(|| panic!("the loser is not in the cluster: {plan}"));
    assert_eq!(member["tier"], "revision_label", "{plan}");
    let check = unit_check(&plan, &unit);
    assert!(
        check["members"]
            .as_array()
            .is_some_and(|ms| ms.iter().all(|m| m["owned"] == true)),
        "the admin grant owns every member: {plan}"
    );

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(
        snapshot(&pool, &[a, b]).await,
        before,
        "another owner's claim is never merged on the strength of the caller's revision \
         label (a_newer={a_newer}): {out}"
    );
    let refused = result_for(&out, &unit);
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(refused["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert_eq!(check["applies"], false, "predicted: {plan}");
    assert!(check["cross_owner"].is_string(), "predicted: {plan}");
    assert!(in_review(&out, &unit), "{out}");

    // Control: the caller's own revision-label cluster commits.
    let control = format!("cluster:{roof_revised}");
    assert_eq!(result_for(&out, &control)["ok"], true, "{out}");
    assert!(
        is_marked_onto(&pool, roof, roof_revised).await,
        "the control cluster applied"
    );
    assert_eq!(unit_check(&plan, &control)["applies"], true, "{plan}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_apply_never_retires_another_owners_claim_through_a_revision_label(pool: PgPool) {
    a_revision_label_never_steers_an_admin_apply_across_owners(pool, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_apply_never_makes_another_owners_claim_a_revision_survivor(pool: PgPool) {
    a_revision_label_never_steers_an_admin_apply_across_owners(pool, false).await;
}

/// B5 (A7), the shared-id half. Over HTTP with `claims:admin` and a live
/// grant, on an application-role server: the caller's claim and another
/// owner's claim share a strong id, so they cluster. The admin grant owns
/// every member, yet a cluster of two owners is never marked, whatever the
/// caller's grant: the unit fails `CROSS_OWNER_MEMBER`, is listed in
/// `review`, was predicted by `unit_check`, and neither claim changes.
/// Control: a cluster of the caller's own claims is marked in the same apply.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_id_never_marks_across_owners_even_for_an_admin(pool: PgPool) {
    let bytes = profile_bytes();
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write", "claims:admin"]).await;
    seed_admin_grant(&pool, &auth).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "item-shared-id").await;
    let theirs = seed(
        &pool,
        other,
        other_group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let mine = seed(
        &pool,
        caller,
        caller_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let roof_old = seed(
        &pool,
        caller,
        caller_group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let roof_new = seed(
        &pool,
        caller,
        caller_group,
        "public",
        ROOF_B,
        &[FAMILY],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[mine, theirs]).await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    let unit = format!("cluster:{theirs}");
    assert!(
        unit_marks(&plan, &unit)
            .iter()
            .any(|m| m["dup"] == mine.to_string() && m["rule"] == "strong_id"),
        "precondition: a shared strong id clusters the two owners' claims: {plan}"
    );
    let check = unit_check(&plan, &unit);
    assert!(
        check["members"]
            .as_array()
            .is_some_and(|ms| ms.iter().all(|m| m["owned"] == true)),
        "precondition: the admin grant owns every member: {plan}"
    );
    assert!(check["cross_owner"].is_string(), "predicted: {plan}");
    assert_eq!(check["review"], true, "predicted: {plan}");
    assert_eq!(check["applies"], false, "predicted: {plan}");

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    let refused = result_for(&out, &unit);
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(refused["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert!(in_review(&out, &unit), "{out}");
    let reason = out["review"][0]["reason"]
        .as_str()
        .expect("reason")
        .to_string();
    assert!(
        reason.contains(&mine.to_string()) && reason.contains(&theirs.to_string()),
        "{reason}"
    );
    for agent in [caller, other] {
        assert!(
            !out.to_string().contains(&agent.to_string()),
            "no author or owner id in the answer: {out}"
        );
    }
    assert_eq!(snapshot(&pool, &[mine, theirs]).await, before);

    let control = format!("cluster:{roof_new}");
    assert_eq!(result_for(&out, &control)["ok"], true, "{out}");
    assert!(is_marked_onto(&pool, roof_old, roof_new).await, "{out}");
    assert!(!in_review(&out, &control), "{out}");
    // F12: the mark names the HTTP caller, not the server agent.
    let marked_by: Value = sqlx::query_scalar(
        "SELECT properties->'dedup'->'marked_by' FROM edges WHERE source_id = $1 \
            AND relationship = 'same_as' AND valid_to IS NULL",
    )
    .bind(roof_old)
    .fetch_one(&pool)
    .await
    .expect("identity edge");
    assert_eq!(marked_by, json!(caller.to_string()));
}

/// A mark is the CALLER's act, on its own stamped transaction: a
/// `claims:admin` caller (live grant) planning a same-owner cluster inside a
/// group it cannot write owns every member and passes the cross-owner rule,
/// yet `unit_check` predicts from the act's own write predicates that it may
/// not mark, and apply writes nothing. Control: the caller's own cluster is
/// marked in the same apply.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_never_marks_inside_a_group_it_cannot_write(pool: PgPool) {
    let bytes = profile_bytes();
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write", "claims:admin"]).await;
    seed_admin_grant(&pool, &auth).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let (z, z_group) = fixture::seed_agent_with_group(&pool, "item-other-group").await;
    let z_new = seed(
        &pool,
        z,
        z_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let z_old = seed(
        &pool,
        z,
        z_group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let roof_old = seed(
        &pool,
        caller,
        caller_group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let roof_new = seed(
        &pool,
        caller,
        caller_group,
        "public",
        ROOF_B,
        &[FAMILY],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[z_new, z_old]).await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    let unit = format!("cluster:{z_new}");
    let check = unit_check(&plan, &unit);
    assert_eq!(check["cross_owner"], Value::Null, "one owner: {plan}");
    assert!(
        check["members"]
            .as_array()
            .is_some_and(|ms| ms.iter().all(|m| m["owned"] == true)),
        "the admin grant owns every member: {plan}"
    );
    assert_eq!(mark_check(check, z_old)["may_mark"], false, "{plan}");
    assert_eq!(check["applies"], false, "{plan}");
    assert_eq!(
        mark_check(unit_check(&plan, &format!("cluster:{roof_new}")), roof_old)["may_mark"],
        true,
        "{plan}"
    );

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    let refused = result_for(&out, &unit);
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(refused["code"], "MARK_REFUSED", "{out}");
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains(&z_new.to_string())),
        "names the canonical it may not mark onto: {out}"
    );
    assert!(!in_review(&out, &unit), "{out}");
    assert_eq!(snapshot(&pool, &[z_new, z_old]).await, before);
    assert!(is_marked_onto(&pool, roof_old, roof_new).await, "{out}");
}

/// A cluster of two claims a stranger AUTHORED, filed in the server agent's
/// own group. Before ownership P1 the per-member check counted authorship and
/// refused it; a claim's owner is now its owner group, so the cluster is the
/// agent's group's and the agent, a writer there, marks it (writers get
/// credit, teams own). The agent's own cluster is marked in the same apply.
#[sqlx::test(migrations = "../../migrations")]
async fn a_strangers_cluster_in_the_callers_group_is_the_callers_to_mark(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "item-host-guest").await;
    let theirs_new = seed(
        &pool,
        stranger,
        group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let theirs_old = seed(
        &pool,
        stranger,
        group,
        "public",
        PUMP_C,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let roof_old = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let roof_new = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF_B,
        &[FAMILY],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[theirs_new, theirs_old]).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let unit = format!("cluster:{theirs_new}");
    let check = unit_check(&plan, &unit);
    assert_eq!(check["cross_owner"], Value::Null, "one owner: {plan}");
    assert!(!names_foreign_member(check, theirs_old), "{plan}");
    assert_eq!(check["applies"], true, "{plan}");

    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(result_for(&out, &unit)["ok"], true, "{out}");
    assert_ne!(
        snapshot(&pool, &[theirs_new, theirs_old]).await,
        before,
        "the cluster was written"
    );
    assert!(
        is_marked_onto(&pool, theirs_old, theirs_new).await,
        "the stranger-authored loser is marked onto its survivor: {out}"
    );
    assert!(
        is_marked_onto(&pool, roof_old, roof_new).await,
        "control: {out}"
    );
}

/// A caller never marks onto a canonical whose owning group it cannot write,
/// even its own PUBLIC claim filed in such a group (which the dedup act's
/// database predicate alone would admit). Since ownership P1 a claim's owner
/// is its owner group, so a cluster whose survivor sits in another group than
/// its loser is two owners and is refused by the owner rule first
/// (`CROSS_OWNER_MEMBER`, `review`), before `canonical_refusal`'s own group
/// check, which a cluster can no longer reach (every member must be one
/// owner group the caller writes) and stays as defence in depth. Predicted,
/// refused, nothing written. Control: a cluster in the caller's own group is
/// marked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_canonical_in_a_group_the_caller_cannot_write_is_never_marked_onto(pool: PgPool) {
    let mut v = profile_value();
    v["merge"]["survivor_add"] = json!([]);
    v["merge"]["carry_ids"] = json!(false);
    let bytes = serde_json::to_vec(&v).expect("profile");
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (_host, host_group) = fixture::seed_agent_with_group(&pool, "item-host").await;
    let survivor = seed(
        &pool,
        agent,
        host_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let loser = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let roof_old = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let roof_new = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF_B,
        &[FAMILY],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[survivor, loser]).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let unit = format!("cluster:{survivor}");
    assert_eq!(
        unit_writes(&plan)
            .iter()
            .find(|u| u["unit"] == unit)
            .map(|u| u["writes"].clone()),
        Some(json!([])),
        "precondition: the mark is the unit's only write: {plan}"
    );
    let check = unit_check(&plan, &unit);
    assert_eq!(check["review"], true, "two owner groups: {plan}");
    assert!(names_foreign_member(check, survivor), "{plan}");
    assert_eq!(check["applies"], false, "{plan}");

    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    let refused = result_for(&out, &unit);
    assert_eq!(refused["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert!(in_review(&out, &unit), "{out}");
    assert_eq!(snapshot(&pool, &[survivor, loser]).await, before);
    assert_eq!(identity_edges(&pool, loser).await, 0);
    assert!(
        is_marked_onto(&pool, roof_old, roof_new).await,
        "control: {out}"
    );
}

/// The signal pass's clusters take the same rules as the main pass's: a
/// signal cluster across owners (owner groups) goes to review, a same-owner one is marked
/// (with the signal unit's name), and one revert undoes it.
#[sqlx::test(migrations = "../../migrations")]
async fn signal_clusters_are_marked_reviewed_and_reverted_like_main_clusters(pool: PgPool) {
    const SIGNAL: &str = "tracked-lead";
    let mut v = profile_value();
    v["signal_dedup"] = json!({
        "family_label": SIGNAL,
        "family_kind": "index",
        "hygiene_write": {"add": ["{run_tag}"], "remove": ["{family}"]},
        "fields": {"entity": {"pipe_position": 1}, "deadline": {"keys": ["due:"]}},
        "ids": {"reject": ["iso_date", "us_date", "bare_year", "year_range", "fiscal_year",
                           "clock_time", "money", "percent"]},
        "merge": {"survivor_add": ["{run_tag}"]}
    });
    let bytes = serde_json::to_vec(&v).expect("profile");
    let root = profile_root(&bytes);
    let (server, agent, group, _) = app_role_server_with_maintenance(
        &pool,
        config_allowing(Some(&root), None, 5000, &[FAMILY, SIGNAL]),
    )
    .await;
    let (stranger, stranger_group) =
        fixture::seed_agent_with_group(&pool, "item-signal-guest").await;
    // The agent writes the stranger's group too, so only the owner rule (a
    // claim's owner is its owner group) sends the roof cluster to review.
    add_raw_writer(&pool, stranger_group, agent).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let mine_new = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_A,
        &[SIGNAL],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let mine_old = seed(
        &pool,
        agent,
        group,
        "public",
        PUMP_C,
        &[SIGNAL],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let roof_mine = seed(
        &pool,
        agent,
        group,
        "public",
        ROOF_B,
        &[SIGNAL],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let roof_theirs = seed(
        &pool,
        stranger,
        stranger_group,
        "public",
        ROOF,
        &[SIGNAL],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[mine_new, mine_old, roof_mine, roof_theirs]).await;

    let p = plan_params_path(
        "profile.json",
        &profile_hash(&bytes),
        &["hygiene", "dedup", "signal_dedup"],
    );
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let marked = format!("signal_cluster:{mine_new}");
    let reviewed = format!("signal_cluster:{roof_mine}");
    assert_eq!(unit_check(&plan, &marked)["applies"], true, "{plan}");
    assert_eq!(unit_check(&plan, &reviewed)["review"], true, "{plan}");

    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    assert_eq!(result_for(&out, &marked)["ok"], true, "{out}");
    assert!(is_marked_onto(&pool, mine_old, mine_new).await, "{out}");
    assert_eq!(out["applied_marks"][0]["unit"], marked, "{out}");
    assert_eq!(
        result_for(&out, &reviewed)["code"],
        "CROSS_OWNER_MEMBER",
        "{out}"
    );
    assert!(in_review(&out, &reviewed), "{out}");
    assert_eq!(identity_edges(&pool, roof_theirs).await, 0);
    assert_eq!(identity_edges(&pool, roof_mine).await, 0);

    let reverted = first_text(
        &revert_label_dedup(&server, &viewer, revert_params(&out), None)
            .await
            .expect("revert"),
    );
    assert_eq!(reverted["status"], "reverted", "{reverted}");
    assert_eq!(
        snapshot(&pool, &[mine_new, mine_old, roof_mine, roof_theirs]).await,
        before
    );
}

// ── One owner group, whoever authored its claims ───────────────────────────

/// Link `agent` to human operator `operator` (migration 107), on the
/// privileged harness connection.
async fn link_to_operator(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = epigraph_db::AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("link the agent to its operator");
    assert!(out.membership_live && out.link_live, "{out:?}");
}

/// Whether the plan's cluster for `survivor` has `loser` as a revision-label
/// member.
fn revision_member(plan: &Value, survivor: Uuid, loser: Uuid) -> bool {
    plan["clusters"].as_array().is_some_and(|cs| {
        cs.iter().any(|c| {
            c["survivor"] == survivor.to_string()
                && c["members"].as_array().is_some_and(|ms| {
                    ms.iter()
                        .any(|m| m["id"] == loser.to_string() && m["tier"] == "revision_label")
                })
        })
    })
}

/// Two agents' claims filed in ONE owner group (one the `claims:admin` caller
/// writes, so the mark is the caller's own act) are one owner: a revision
/// label between them applies, while, in the same apply, a revision label
/// from one of them in another group to an unlinked agent's claim in a third
/// is refused. The agents share an operator, which no longer matters
/// (ownership P1: the owner is the owner group, not the author or its
/// operator).
#[sqlx::test(migrations = "../../migrations")]
async fn a_revision_label_between_two_agents_of_one_operator_applies_for_an_admin(pool: PgPool) {
    let bytes = serde_json::to_vec(&profile_for(Join::RevisionLabel)).expect("profile");
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (caller, auth, viewer) = seed_caller(&pool, &["claims:write", "claims:admin"]).await;
    seed_admin_grant(&pool, &auth).await;
    let caller_group = personal_group_of(&pool, caller).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "item-operator").await;
    let (y1, y1_group) = fixture::seed_agent_with_group(&pool, "item-agent-one").await;
    let (y2, _) = fixture::seed_agent_with_group(&pool, "item-agent-two").await;
    let (z, z_group) = fixture::seed_agent_with_group(&pool, "item-unlinked").await;
    link_to_operator(&pool, y1, operator).await;
    link_to_operator(&pool, y2, operator).await;

    let original = seed(
        &pool,
        y2,
        caller_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let revision = seed(
        &pool,
        y1,
        caller_group,
        "public",
        PUMP_REVISED,
        &[FAMILY, &format!("revises:{original}")],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let foreign = seed(
        &pool,
        z,
        z_group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let foreign_revision = seed(
        &pool,
        y1,
        y1_group,
        "public",
        ROOF_REVISED,
        &[FAMILY, &format!("revises:{foreign}")],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let control_before = snapshot(&pool, &[foreign, foreign_revision]).await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    assert!(revision_member(&plan, revision, original), "{plan}");
    assert!(revision_member(&plan, foreign_revision, foreign), "{plan}");
    let unit = format!("cluster:{revision}");
    let control = format!("cluster:{foreign_revision}");
    assert_eq!(unit_check(&plan, &unit)["applies"], true, "{plan}");
    assert_eq!(
        unit_check(&plan, &unit)["cross_owner"],
        Value::Null,
        "{plan}"
    );
    assert_eq!(unit_check(&plan, &control)["applies"], false, "{plan}");

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(result_for(&out, &unit)["ok"], true, "{out}");
    assert!(
        is_marked_onto(&pool, original, revision).await,
        "the operator's two agents' claims merged: {out}"
    );
    let refused = result_for(&out, &control);
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(refused["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert_eq!(
        snapshot(&pool, &[foreign, foreign_revision]).await,
        control_before
    );
}

/// An operator's claim and its agent's claim filed in the operator's group
/// are one owner: over HTTP with `claims:write`, the operator controls both
/// as a writer of that group (not through an operator arm, which is gone:
/// ownership P1), so a revision label between them applies, while, in the
/// same apply, one to an unlinked agent's claim in its own group is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_merges_its_own_claim_with_its_agents_through_a_revision_label(pool: PgPool) {
    let bytes = serde_json::to_vec(&profile_for(Join::RevisionLabel)).expect("profile");
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (operator, operator_group) = fixture::seed_human_operator(&pool, "item-operator").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "item-operated").await;
    let (z, z_group) = fixture::seed_agent_with_group(&pool, "item-unlinked").await;
    link_to_operator(&pool, agent, operator).await;
    let viewer = Viewer::resolve(&pool, operator).await.expect("viewer");
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(operator),
        owner_id: Some(Uuid::new_v4()),
        client_type: epigraph_auth::ClientType::Human,
        scopes: s(&["claims:write"]),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };

    // The agent's claim sits in the operator's group, which both may write.
    let agents = seed(
        &pool,
        agent,
        operator_group,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-08-01T00:00:00Z",
    )
    .await;
    let operators = seed(
        &pool,
        operator,
        operator_group,
        "public",
        PUMP_REVISED,
        &[FAMILY, &format!("revises:{agents}")],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let foreign = seed(
        &pool,
        z,
        z_group,
        "public",
        ROOF,
        &[FAMILY],
        "2026-09-02T00:00:00Z",
    )
    .await;
    let foreign_revision = seed(
        &pool,
        operator,
        operator_group,
        "public",
        ROOF_REVISED,
        &[FAMILY, &format!("revises:{foreign}")],
        "2026-09-03T00:00:00Z",
    )
    .await;
    let control_before = snapshot(&pool, &[foreign, foreign_revision]).await;

    let p = plan_params_json(&bytes, DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    assert!(revision_member(&plan, operators, agents), "{plan}");
    let unit = format!("cluster:{operators}");
    let control = format!("cluster:{foreign_revision}");
    // Precondition: the operator owns both members.
    assert!(
        unit_check(&plan, &unit)["members"]
            .as_array()
            .is_some_and(|ms| ms.len() == 2 && ms.iter().all(|m| m["owned"] == true)),
        "{plan}"
    );
    assert_eq!(unit_check(&plan, &unit)["applies"], true, "{plan}");
    assert_eq!(unit_check(&plan, &control)["applies"], false, "{plan}");

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(result_for(&out, &unit)["ok"], true, "{out}");
    assert!(
        is_marked_onto(&pool, agents, operators).await,
        "the operator's claim and its agent's merged: {out}"
    );
    let refused = result_for(&out, &control);
    assert_eq!(refused["ok"], false, "{out}");
    assert_eq!(refused["code"], "CROSS_OWNER_MEMBER", "{out}");
    assert_eq!(
        snapshot(&pool, &[foreign, foreign_revision]).await,
        control_before
    );
}

// ── A1: only operator-allowlisted index families ────────────────────────────

/// The family allowlist is decided from the profile alone, before any read: a
/// server with no `ScopedPool` (whose every read fails) answers
/// `FAMILY_NOT_ALLOWED` for plan, apply and probe, and an empty allowlist
/// refuses every family. Calibrated: with the family allowlisted the same
/// server gets past the check and fails at the read instead.
#[sqlx::test(migrations = "../../migrations")]
async fn a_family_off_the_allowlist_is_refused_before_any_read(pool: PgPool) {
    // Inline profiles are an HTTP caller's.
    let (_caller, auth, viewer) = seed_caller(&pool, &["claims:read", "claims:write"]).await;
    let bytes = profile_bytes();
    for allowed in [&[][..], &["some-other-index"][..]] {
        let server = build_unscoped_test_server(pool.clone())
            .with_label_dedup_config(config_allowing(None, None, 5000, allowed));
        let p = plan_params_json(&bytes, DEDUP);
        let e = plan_label_dedup(
            &server,
            &viewer,
            plan_params_json(&bytes, DEDUP),
            Some(&auth),
        )
        .await
        .expect_err("plan refused");
        assert_eq!(code(&e), "FAMILY_NOT_ALLOWED", "{allowed:?}: {}", e.message);
        let e = apply_label_dedup(&server, &viewer, apply_params(&p, "00"), Some(&auth))
            .await
            .expect_err("apply refused");
        assert_eq!(code(&e), "FAMILY_NOT_ALLOWED", "{}", e.message);
        let e = probe_label_dedup(
            &server,
            &viewer,
            ProbeLabelDedupParams {
                profile_path: None,
                profile_json: p.profile_json.clone(),
                profile_claim_id: None,
                profile_hash: p.profile_hash.clone(),
                candidates: vec![],
                include_closed_signals: false,
                max_claims: None,
            },
            Some(&auth),
        )
        .await
        .expect_err("probe refused");
        assert_eq!(code(&e), "FAMILY_NOT_ALLOWED", "{}", e.message);
    }
    // Calibration: allowlisted, the same unscoped server reaches the read.
    let server =
        build_unscoped_test_server(pool.clone()).with_label_dedup_config(config(None, None, 5000));
    let e = plan_label_dedup(
        &server,
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("no ScopedPool");
    assert!(
        e.message.contains("ScopedPool"),
        "reached the read: {}",
        e.message
    );
}

/// The kind half of the same check, also before any read, on every tool: a
/// family declared `knowledge` is refused on a server whose every read fails
/// (so a refusal after the read could not pass), for the main family on
/// plan, apply and probe, and for a signal or lifecycle family the engine
/// would not even read under the sections asked (only the tool's check sees
/// them). A lifecycle family off the allowlist is refused the same way.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_index_family_is_refused_before_any_read_by_every_tool(pool: PgPool) {
    let (_caller, auth, viewer) = seed_caller(&pool, &["claims:read", "claims:write"]).await;
    let unscoped = |families: &[&str]| {
        build_unscoped_test_server(pool.clone())
            .with_label_dedup_config(config_allowing(None, None, 5000, families))
    };
    let mut knowledge = profile_value();
    knowledge["family_kind"] = json!("knowledge");
    let bytes = serde_json::to_vec(&knowledge).expect("json");
    let server = unscoped(&[FAMILY]);
    let p = plan_params_json(&bytes, DEDUP);
    let e = plan_label_dedup(&server, &viewer, p.clone(), Some(&auth))
        .await
        .expect_err("plan");
    assert_eq!(code(&e), "FAMILY_NOT_INDEX", "{}", e.message);
    let e = apply_label_dedup(&server, &viewer, apply_params(&p, "00"), Some(&auth))
        .await
        .expect_err("apply");
    assert_eq!(code(&e), "FAMILY_NOT_INDEX", "{}", e.message);
    let e = probe_label_dedup(
        &server,
        &viewer,
        ProbeLabelDedupParams {
            profile_path: None,
            profile_json: p.profile_json.clone(),
            profile_claim_id: None,
            profile_hash: p.profile_hash.clone(),
            candidates: vec![],
            include_closed_signals: false,
            max_claims: None,
        },
        Some(&auth),
    )
    .await
    .expect_err("probe");
    assert_eq!(code(&e), "FAMILY_NOT_INDEX", "{}", e.message);

    // A signal family of knowledge, under sections that never read it.
    let mut signal = profile_value();
    signal["signal_dedup"] = json!({
        "family_label": "tracked-lead",
        "family_kind": "knowledge",
        "hygiene_write": {"add": ["{run_tag}"], "remove": ["{family}"]},
        "merge": {"survivor_add": ["{run_tag}"]}
    });
    let bytes = serde_json::to_vec(&signal).expect("json");
    let e = plan_label_dedup(
        &unscoped(&[FAMILY, "tracked-lead"]),
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("signal family of knowledge");
    assert_eq!(code(&e), "FAMILY_NOT_INDEX", "{}", e.message);

    // A lifecycle signal family: of knowledge, then an index off the list.
    let lifecycle = |kind: &str| {
        let mut v = profile_value();
        v["lifecycle"] = json!({
            "signal_family_label": "tracked-signal",
            "signal_family_kind": kind,
            "signal_exclude_labels": ["resolved"],
            "target_exclude_labels": [],
            "age_key": ["created_at"],
            "max_age_days": 30,
            "graduate_add": ["resolved", "{run_tag}"],
            "age_out_add": ["resolved", "{run_tag}"]
        });
        serde_json::to_vec(&v).expect("json")
    };
    let e = plan_label_dedup(
        &unscoped(&[FAMILY, "tracked-signal"]),
        &viewer,
        plan_params_json(&lifecycle("knowledge"), DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("lifecycle family of knowledge");
    assert_eq!(code(&e), "FAMILY_NOT_INDEX", "{}", e.message);
    let e = plan_label_dedup(
        &unscoped(&[FAMILY]),
        &viewer,
        plan_params_json(&lifecycle("index"), DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("lifecycle family not allowlisted");
    assert_eq!(code(&e), "FAMILY_NOT_ALLOWED", "{}", e.message);
    assert!(e.message.contains("tracked-signal"), "{}", e.message);
    // Calibration: both allowlisted, the same server reaches the read.
    let e = plan_label_dedup(
        &unscoped(&[FAMILY, "tracked-signal"]),
        &viewer,
        plan_params_json(&lifecycle("index"), DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("no ScopedPool");
    assert!(e.message.contains("ScopedPool"), "{}", e.message);
}

/// A family the profile declares `knowledge` is refused even when its label is
/// allowlisted, and so is a profile whose OTHER family (the signal pass's) is
/// not allowlisted.
#[sqlx::test(migrations = "../../migrations")]
async fn every_family_a_profile_names_must_be_an_allowlisted_index(pool: PgPool) {
    let (_caller, auth, viewer) = seed_caller(&pool, &["claims:read"]).await;
    let server = superuser_server(&pool, config(None, None, 5000)).await;
    let mut knowledge = profile_value();
    knowledge["family_kind"] = json!("knowledge");
    let bytes = serde_json::to_vec(&knowledge).expect("json");
    let e = plan_label_dedup(
        &server,
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("knowledge");
    assert_eq!(code(&e), "FAMILY_NOT_INDEX", "{}", e.message);

    let mut with_signal = profile_value();
    with_signal["signal_dedup"] = json!({
        "family_label": "tracked-lead",
        "family_kind": "index",
        "hygiene_write": {"add": ["{run_tag}"], "remove": ["{family}"]},
        "merge": {"survivor_add": ["{run_tag}"]}
    });
    let bytes = serde_json::to_vec(&with_signal).expect("json");
    let e = plan_label_dedup(
        &server,
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await
    .expect_err("signal family not allowlisted");
    assert_eq!(code(&e), "FAMILY_NOT_ALLOWED", "{}", e.message);
    assert!(e.message.contains("tracked-lead"), "{}", e.message);
    // Control: allowlisting it too admits the profile.
    let server = superuser_server(
        &pool,
        config_allowing(None, None, 5000, &[FAMILY, "tracked-lead"]),
    )
    .await;
    plan_label_dedup(
        &server,
        &viewer,
        plan_params_json(&bytes, DEDUP),
        Some(&auth),
    )
    .await
    .expect("both families allowlisted");
}

/// Whether `message` is the named refusal a label write onto a claim in a
/// group the write identity cannot write answers (backlog 3e7bfee3,
/// `tools::claims::label_not_writer`), for `claim`: it names the claim, says
/// nothing was written, names the audited admin path, and is not the raw
/// row-security error.
fn is_named_not_writer(message: &str, claim: Uuid) -> bool {
    message.contains(&claim.to_string())
        && message.contains("nothing was written")
        && message.contains("claims:admin")
        && !message.contains("row-level security")
}

/// `apply_label_dedup`'s label writes go through `update_labels`' per-claim
/// path (backlog 8672f843): a hygiene unit whose target the server agent
/// AUTHORED (so the ownership checks admit it) but which is owned by a group
/// the agent's stamp cannot write is refused by the database, and the unit
/// fails with the named not-writer refusal, not an internal error, with
/// nothing written. The plan predicted it (`applies: false`). Calibration: the
/// agent's own-group hygiene unit in the same apply commits.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_label_write_the_claims_group_refuses_is_the_named_refusal(pool: PgPool) {
    let bytes = profile_bytes();
    let root = profile_root(&bytes);
    let (server, agent, group, viewer) =
        app_role_server(&pool, config(Some(&root), None, 5000)).await;
    let (_stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-group").await;
    let in_foreign_group = seed(
        &pool,
        agent,
        stranger_group,
        "public",
        ROOF,
        &[FAMILY, "tracked-item-duplicate"],
        "2026-09-05T00:00:00Z",
    )
    .await;
    let in_own_group = seed(
        &pool,
        agent,
        group,
        "public",
        GATE,
        &[FAMILY, "tracked-item-duplicate"],
        "2026-09-06T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[in_foreign_group]).await;

    let p = plan_params_path("profile.json", &profile_hash(&bytes), DEDUP);
    let plan = plan_ok(&server, &viewer, p.clone(), None).await;
    let foreign_unit = format!("hygiene:{in_foreign_group}");
    let own_unit = format!("hygiene:{in_own_group}");
    assert_eq!(
        unit_check(&plan, &foreign_unit)["applies"],
        false,
        "predicted: {plan}"
    );
    assert_eq!(unit_check(&plan, &own_unit)["applies"], true, "{plan}");

    let out = apply_ok(&server, &viewer, apply_params(&p, &plan_hash(&plan)), None).await;
    let failed = result_for(&out, &foreign_unit);
    assert_eq!(failed["ok"], false, "{out}");
    let message = failed["error"].as_str().unwrap_or_default();
    assert!(
        is_named_not_writer(message, in_foreign_group),
        "the unit's refusal is the named not-writer refusal, not an internal error: {out}"
    );
    assert_eq!(
        snapshot(&pool, &[in_foreign_group]).await,
        before,
        "nothing written"
    );

    assert_eq!(
        result_for(&out, &own_unit)["ok"],
        true,
        "calibration: {out}"
    );
    assert!(
        !labels_of(&pool, in_own_group)
            .await
            .contains(&FAMILY.to_string()),
        "calibration: the own-group hygiene write landed"
    );
}

/// `revert_label_dedup`'s label writes take the same per-claim path (backlog
/// 8672f843): reverting a recorded change on a claim the server agent authored
/// but whose owning group its stamp cannot write fails that step with the
/// named not-writer refusal, with nothing written, and the revert reports
/// `partial`. The claim CARRIES the label the revert removes, so the step is a
/// real write the database decides, not a no-op. Calibration: the same revert
/// of the agent's own-group claim succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_label_write_the_claims_group_refuses_is_the_named_refusal(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool, config(None, None, 5000)).await;
    let (_stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "item-group").await;
    let in_foreign_group = seed(
        &pool,
        agent,
        stranger_group,
        "public",
        ROOF,
        &[RUN_TAG],
        "2026-09-05T00:00:00Z",
    )
    .await;
    let in_own_group = seed(
        &pool,
        agent,
        group,
        "public",
        GATE,
        &[RUN_TAG],
        "2026-09-06T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[in_foreign_group]).await;
    let recorded = |id: Uuid| {
        json!({
            "unit": format!("hygiene:{id}"), "claim_id": id,
            "labels_added": [RUN_TAG], "labels_removed": [FAMILY],
        })
    };
    let params: RevertLabelDedupParams = serde_json::from_value(json!({
        "applied_units": [recorded(in_own_group), recorded(in_foreign_group)],
        "applied_marks": [],
    }))
    .expect("revert params");

    let out = first_text(
        &revert_label_dedup(&server, &viewer, params, None)
            .await
            .expect("revert"),
    );
    assert_eq!(out["status"], "partial", "{out}");
    let step = |id: Uuid| {
        out["steps"]
            .as_array()
            .and_then(|s| s.iter().find(|s| s["claim_id"] == id.to_string()))
            .unwrap_or_else(|| panic!("no step for {id}: {out}"))
            .clone()
    };
    let refused = step(in_foreign_group);
    assert_eq!(refused["ok"], false, "{out}");
    assert!(
        is_named_not_writer(
            refused["error"].as_str().unwrap_or_default(),
            in_foreign_group
        ),
        "the step's refusal is the named not-writer refusal, not an internal error: {out}"
    );
    assert_eq!(
        snapshot(&pool, &[in_foreign_group]).await,
        before,
        "nothing written"
    );

    assert_eq!(step(in_own_group)["ok"], true, "calibration: {out}");
    assert_eq!(
        sorted(labels_of(&pool, in_own_group).await),
        sorted(s(&[FAMILY])),
        "calibration: the own-group revert landed"
    );
}

// ── Ownership P1: a claim's owner is its OWNER GROUP ────────────────────────
//
// Backlog 2e2c3ec3 ("teams own, writers get credit"): label dedup's owner
// rule (`cross_owner`, and the member check every cluster member takes)
// compares claims' owner groups, not their authors or the authors' operators.
// On the APPLICATION ROLE over HTTP, with human callers, unarmed and armed.
//
// Verified to fail on the tree before the re-key: the two-author cluster was
// `review` with `CROSS_OWNER_MEMBER` (two unlinked authors were two owners,
// and the caller, author of neither, owned neither member), and the
// one-author two-group cluster applied (one author was one owner).

/// A human's OAuth token over `agent`, its graph agent.
fn human_token(agent: Uuid) -> epigraph_auth::AuthContext {
    epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: epigraph_auth::ClientType::Human,
        scopes: vec!["claims:read".into(), "claims:write".into()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// A raw `writer` row for `agent` in `group` (a personal group: live for an
/// agent bound to no human, as migration 236 counts it).
async fn add_raw_writer(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn arm_operator_binding(pool: &PgPool) {
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(pool)
        .await
        .expect("arm the operator binding");
}

/// Two claims in ONE owner group by two authors linked to no one (two
/// humans): one owner. A third writer of the group, author of neither, plans
/// the cluster as applicable and applies it: the loser is marked onto the
/// survivor.
async fn two_authors_in_one_group_are_one_owner(pool: PgPool, armed: bool) {
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (adm, _) = fixture::seed_human_operator(&pool, "ldo-one-admin").await;
    let (a, _) = fixture::seed_human_operator(&pool, "ldo-one-a").await;
    let (b, _) = fixture::seed_human_operator(&pool, "ldo-one-b").await;
    let (w, _) = fixture::seed_human_operator(&pool, "ldo-one-w").await;
    let team = fixture::verb_team_group(&pool, "Synthetic dedup team", adm).await;
    for agent in [a, b, w] {
        fixture::verb_team_group_add(&pool, team, agent, "writer").await;
    }
    if armed {
        arm_operator_binding(&pool).await;
    }
    let first = seed(
        &pool,
        a,
        team,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let second = seed(
        &pool,
        b,
        team,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let auth = human_token(w);
    let viewer = Viewer::resolve(&pool, w).await.expect("viewer");
    let p = plan_params_json(&profile_bytes(), ALL);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    let survivor: Uuid = plan["clusters"][0]["survivor"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("PREMISE: one cluster: {plan}"));
    let loser = if survivor == first { second } else { first };
    let unit = format!("cluster:{survivor}");
    let check = unit_check(&plan, &unit);
    assert_eq!(check["review"], false, "armed={armed}: one owner: {plan}");
    assert_eq!(check["cross_owner"], Value::Null, "armed={armed}: {plan}");
    assert_eq!(
        check["applies"], true,
        "armed={armed}: a writer of the group may dedup it: {plan}"
    );

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    assert_eq!(result_for(&out, &unit)["ok"], true, "armed={armed}: {out}");
    assert!(
        is_marked_onto(&pool, loser, survivor).await,
        "armed={armed}: the loser is marked onto the survivor"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_authors_in_one_owner_group_are_one_owner_unarmed(pool: PgPool) {
    two_authors_in_one_group_are_one_owner(pool, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_authors_in_one_owner_group_are_one_owner_armed(pool: PgPool) {
    two_authors_in_one_group_are_one_owner(pool, true).await;
}

/// One author's claims in TWO owner groups: two owners, whatever the caller
/// (here that author, a writer of both groups). The cluster is `review`
/// (`CROSS_OWNER_MEMBER`), nothing of it lands, and a later unit (a
/// close-out in one of the groups) still commits: the positive control.
async fn one_author_in_two_groups_is_two_owners(pool: PgPool, armed: bool) {
    let (server, _, _, _) = app_role_server(&pool, config(None, None, 5000)).await;
    let (a, _) = fixture::seed_human_operator(&pool, "ldo-two-a").await;
    let first_team = fixture::verb_team_group(&pool, "Synthetic dedup team one", a).await;
    let second_team = fixture::verb_team_group(&pool, "Synthetic dedup team two", a).await;
    if armed {
        arm_operator_binding(&pool).await;
    }
    let first = seed(
        &pool,
        a,
        first_team,
        "public",
        PUMP_A,
        &[FAMILY],
        "2026-10-01T00:00:00Z",
    )
    .await;
    let second = seed(
        &pool,
        a,
        second_team,
        "public",
        PUMP_B,
        &[FAMILY],
        "2026-09-01T00:00:00Z",
    )
    .await;
    let fence = seed(
        &pool,
        a,
        first_team,
        "public",
        FENCE,
        &[FAMILY],
        "2026-07-01T00:00:00Z",
    )
    .await;
    let before = snapshot(&pool, &[first, second]).await;
    let auth = human_token(a);
    let viewer = Viewer::resolve(&pool, a).await.expect("viewer");
    let p = plan_params_json(&profile_bytes(), ALL);
    let plan = plan_ok(&server, &viewer, p.clone(), Some(&auth)).await;
    let survivor = plan["clusters"][0]["survivor"]
        .as_str()
        .unwrap_or_else(|| panic!("PREMISE: one cluster: {plan}"))
        .to_string();
    let unit = format!("cluster:{survivor}");
    let check = unit_check(&plan, &unit);
    assert_eq!(check["review"], true, "armed={armed}: two owners: {plan}");
    assert_eq!(check["applies"], false, "armed={armed}: {plan}");
    for m in check["members"].as_array().expect("members") {
        assert_eq!(
            m["owned"], true,
            "armed={armed}: PREMISE: the author writes both groups, so only the owner \
             rule refuses: {plan}"
        );
    }

    let out = apply_ok(
        &server,
        &viewer,
        apply_params(&p, &plan_hash(&plan)),
        Some(&auth),
    )
    .await;
    let cluster = result_for(&out, &unit);
    assert_eq!(cluster["ok"], false, "armed={armed}: {out}");
    assert_eq!(
        cluster["code"], "CROSS_OWNER_MEMBER",
        "armed={armed}: {out}"
    );
    assert!(in_review(&out, &unit), "armed={armed}: {out}");
    assert_eq!(
        snapshot(&pool, &[first, second]).await,
        before,
        "armed={armed}: nothing of the cluster landed"
    );
    assert_eq!(
        result_for(&out, &format!("closeout:{fence}"))["ok"],
        true,
        "armed={armed}: POSITIVE CONTROL: the close-out commits: {out}"
    );
    assert!(
        labels_of(&pool, fence)
            .await
            .contains(&"resolved".to_string()),
        "armed={armed}: the close-out wrote"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn one_author_in_two_owner_groups_is_two_owners_unarmed(pool: PgPool) {
    one_author_in_two_groups_is_two_owners(pool, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn one_author_in_two_owner_groups_is_two_owners_armed(pool: PgPool) {
    one_author_in_two_groups_is_two_owners(pool, true).await;
}
