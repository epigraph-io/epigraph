//! `epigraph-operator wire-document-factors` and `reverse-document-factors`,
//! driven through the real binary as a NOBYPASSRLS maintenance login against a
//! `#[sqlx::test]` database migrated 001 -> head.
//!
//! # The fixture
//!
//! A document is ingested by the real MCP ingest, which stores every factor:
//! that is the state the command must restore. [`strip_factors`] then takes
//! the factors away and gives each target the belief it holds without them,
//! which is how an older ingest left a document.

mod viewer_fixture;

use std::path::{Path, PathBuf};
use std::process::Command;

use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const READ_ONLY: &str = "-c default_transaction_read_only=on";

/// `sha256sum` of the calibration.toml the binary was built with.
static CALIBRATION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    use sha2::{Digest, Sha256};
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../calibration.toml");
    hex::encode(Sha256::digest(std::fs::read(file).expect(file)))
});

// ── the command ────────────────────────────────────────────────────────────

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

/// A LOGIN member of `epigraph_maintenance` with nothing else, as the
/// documented operator login is.
struct Login {
    role: String,
    url: String,
}

async fn login(pool: &PgPool) -> Login {
    let role = format!("docfactors_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER NOBYPASSRLS \
         IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create the maintenance login");
    let url = fixture::database_url_for(pool).await;
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    Login {
        url: format!("{scheme}://{role}:probe-only@{host}"),
        role,
    }
}

impl Login {
    fn run(&self, pgoptions: Option<&str>, args: &[&str]) -> Run {
        self.run_with(pgoptions, None, args)
    }

    fn run_with(&self, pgoptions: Option<&str>, calibration: Option<&Path>, args: &[&str]) -> Run {
        let mut command = Command::new(BIN);
        command
            .args(args)
            .env("RUST_LOG", "warn")
            .env_remove("DATABASE_URL")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env_remove("PGOPTIONS")
            .env_remove("CALIBRATION_PATH")
            .env("EPIGRAPH_API", "http://127.0.0.1:9")
            .env(DSN_ENV, &self.url);
        if let Some(options) = pgoptions {
            command.env("PGOPTIONS", options);
        }
        if let Some(path) = calibration {
            command.env("CALIBRATION_PATH", path);
        }
        let out = command.output().expect("spawn epigraph-operator");
        Run {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// The dry run in a session that is read-only by default; its plan.
    fn plan(&self) -> Value {
        let file = scratch("plan.json");
        let run = self.run(
            Some(READ_ONLY),
            &["wire-document-factors", "--out", p(&file)],
        );
        assert_eq!(run.code, 0, "{}", run.show());
        let plan: Value =
            serde_json::from_slice(&std::fs::read(&file).expect("the plan file")).expect("JSON");
        assert_eq!(plan["session_default_read_only"], true, "{}", run.show());
        plan
    }

    /// Apply `plan`, by its digest; the run and its manifest.
    fn apply(&self, plan: &Value, extra: &[&str]) -> (Run, PathBuf) {
        let manifest = scratch("manifest.jsonl");
        let digest = plan["plan_digest"].as_str().expect("a digest");
        let mut args = vec![
            "wire-document-factors",
            "--apply",
            "--confirm-calibration",
            &CALIBRATION,
            "--confirm-plan",
            digest,
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
            "--allow-mode-skew",
        ];
        args.extend_from_slice(extra);
        (self.run(None, &args), manifest)
    }

    async fn drop(self, pool: &PgPool) {
        sqlx::query(&format!("DROP ROLE {}", self.role))
            .execute(pool)
            .await
            .expect("drop the maintenance login");
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-document-factors-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn count(plan: &Value, key: &str) -> u64 {
    plan["counts"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} in {plan}"))
}

fn left(plan: &Value) -> &Value {
    &plan["counts"]["left_without_a_factor"]
}

fn id(v: &Value) -> Uuid {
    v.as_str().expect("an id").parse().expect("a uuid")
}

// ── the documents ──────────────────────────────────────────────────────────

struct Author {
    server: EpiGraphMcpFull,
    viewer: Viewer,
    agent: Uuid,
}

async fn author(pool: &PgPool) -> Author {
    fixture::papers_default_to_an_open_licence(pool).await;
    let signer = AgentSigner::generate();
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type) \
         VALUES ($1, 'document-factors', 'software_agent') RETURNING id",
    )
    .bind(signer.public_key().as_slice())
    .fetch_one(pool)
    .await
    .expect("register the signer");
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::ensure_personal_group(&mut conn, agent)
        .await
        .expect("personal group");
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    Author {
        server: EpiGraphMcpFull::new(pool.clone(), signer, embedder, false)
            .with_scoped_pool(scoped),
        viewer: fixture::public_viewer(pool).await,
        agent,
    }
}

fn atom(tag: &str, letter: char) -> String {
    format!("Document factor atom {letter} of the {tag} document.")
}

fn paragraph(tag: &str, index: usize) -> String {
    format!("Paragraph {index} of the {tag} document, without atoms.")
}

/// `'A'..` is an atom of the first paragraph, `'1'` and `'2'` the paragraphs
/// without atoms.
fn path(end: char) -> String {
    match end.to_digit(10) {
        Some(index) => format!("sections/0/paragraphs/{index}"),
        None => format!(
            "sections/0/paragraphs/0/atoms/{}",
            u32::from(end) - u32::from('A')
        ),
    }
}

async fn claim(pool: &PgPool, tag: &str, end: char) -> Uuid {
    let content = match end.to_digit(10) {
        Some(index) => paragraph(tag, index as usize),
        None => atom(tag, end),
    };
    sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(content)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

async fn edge(pool: &PgPool, tag: &str, source: char, target: char) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
           AND relationship IN ('supports', 'contradicts')",
    )
    .bind(claim(pool, tag, source).await)
    .bind(claim(pool, tag, target).await)
    .fetch_one(pool)
    .await
    .expect("the edge")
}

/// Ingest a document of six atoms and two bare paragraphs with the given
/// relationships (`+` supports, `-` contradicts), in the given order.
async fn ingest(author: &Author, tag: &str, relationships: &[(char, char, char)]) -> Value {
    let relationships: Vec<Value> = relationships
        .iter()
        .map(|&(source, sign, target)| {
            json!({
                "source_path": path(source),
                "target_path": path(target),
                "relationship": if sign == '-' { "contradicts" } else { "supports" },
                "rationale": "stated in the text",
                "strength": 0.8
            })
        })
        .collect();
    let bare = |index: usize| json!({"text": paragraph(tag, index), "atoms": [], "generality": [], "confidence": 0.8});
    let atoms = ['A', 'B', 'C', 'D', 'E', 'F'].map(|l| atom(tag, l));
    let document = json!({
        "source": {
            "title": format!("Document factors: {tag}"),
            "doi": format!("10.9999/document-factors-{tag}"),
            "source_type": "Paper",
            "authors": []
        },
        "thesis": format!("The thesis of the {tag} document."),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "Results", "paragraphs": [{
            "text": format!("The paragraph of the {tag} document."),
            "atoms": atoms,
            "generality": [1, 1, 1, 1, 1, 1],
            "confidence": 0.8,
            "evidence_type": "empirical",
            "methodology": "extraction"
        }, bare(1), bare(2)]}],
        "relationships": relationships
    });
    let result = do_ingest_document(
        &author.server,
        &author.viewer,
        &serde_json::from_value(document).expect("fixture parses"),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("ingest");
    let answer = serde_json::to_value(&result).expect("the answer");
    let answer: Value =
        serde_json::from_str(answer["content"][0]["text"].as_str().expect("text")).expect("JSON");
    assert_eq!(answer["edges_missing_factor"], 0, "PREMISE: {answer}");
    answer
}

/// Take every edge factor away, and give each claim that held one the belief
/// it has without it.
async fn strip_factors(pool: &PgPool) {
    let (_scoped, viewer) = fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let targets: Vec<Uuid> = sqlx::query_scalar(
        "WITH gone AS (DELETE FROM mass_functions WHERE slot_kind = 'edge' RETURNING claim_id) \
         SELECT DISTINCT claim_id FROM gone",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("take the factors away");
    assert!(!targets.is_empty(), "PREMISE: the ingest stored factors");
    for target in targets {
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
                .bind(target)
                .fetch_one(&mut *conn)
                .await
                .expect("count");
        if rows > 0 {
            epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut conn, &viewer, target)
                .await
                .expect("refold");
            continue;
        }
        for sql in [
            "DELETE FROM claim_frames WHERE claim_id = $1",
            "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL, \
                    open_world_mass = 0, belief_frame_id = NULL WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(target)
                .execute(&mut *conn)
                .await
                .expect("empty the cache");
        }
    }
}

// ── what is compared ───────────────────────────────────────────────────────

/// Every belief row (without its id and times), cached belief and frame
/// assignment in the database.
async fn beliefs(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object( \
           'rows', (SELECT jsonb_agg(to_jsonb(m) - 'id' - 'created_at' - 'first_stored_at' \
                      ORDER BY m.claim_id, m.slot_id NULLS FIRST, m.source_agent_id) \
                      FROM mass_functions m), \
           'caches', (SELECT jsonb_agg(jsonb_build_object('id', c.id, 'belief', c.belief, \
                      'plausibility', c.plausibility, 'pignistic', c.pignistic_prob, \
                      'open_world', c.open_world_mass, 'frame', c.belief_frame_id) \
                      ORDER BY c.id) FROM claims c), \
           'frames', (SELECT jsonb_agg(jsonb_build_object('claim', f.claim_id, \
                      'frame', f.frame_id, 'hypothesis', f.hypothesis_index) \
                      ORDER BY f.claim_id, f.frame_id) FROM claim_frames f))",
    )
    .fetch_one(pool)
    .await
    .expect("read the beliefs")
}

/// Equal, numbers to 1e-9.
fn close(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => {
            (a.as_f64().expect("f64") - b.as_f64().expect("f64")).abs() < 1e-9
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| close(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| close(v, w)))
        }
        _ => a == b,
    }
}

fn assert_same_beliefs(got: &Value, want: &Value, what: &str) {
    for part in ["rows", "caches", "frames"] {
        let empty = Vec::new();
        let (got, want) = (
            got[part].as_array().unwrap_or(&empty),
            want[part].as_array().unwrap_or(&empty),
        );
        assert_eq!(got.len(), want.len(), "{what}: number of {part}");
        for (g, w) in got.iter().zip(want) {
            assert!(close(g, w), "{what}: {part}\n got {g}\nwant {w}");
        }
    }
}

/// A digest of every row of every table.
async fn whole_database(pool: &PgPool) -> Vec<(String, i64, Option<String>)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.oid::regclass::text FROM pg_class c \
           JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    let mut out = Vec::new();
    for table in tables {
        let (rows, digest): (i64, Option<String>) = sqlx::query_as(&format!(
            "SELECT count(*), md5(string_agg(t::text, '|' ORDER BY t::text)) FROM {table} t"
        ))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{table}: {e}"));
        out.push((table, rows, digest));
    }
    out
}

/// Every claim the plan stores onto holds the belief its last factor predicts.
async fn assert_as_predicted(pool: &PgPool, plan: &Value) {
    let mut last = std::collections::HashMap::new();
    for f in plan["factors"].as_array().expect("factors") {
        last.insert(id(&f["target"]), f["target_cache_after"].clone());
    }
    for (claim, predicted) in last {
        let now: Value = sqlx::query_scalar(
            "SELECT jsonb_build_object('belief', belief, 'plausibility', plausibility, \
                    'pignistic_prob', pignistic_prob, 'open_world_mass', open_world_mass, \
                    'belief_frame_id', belief_frame_id) FROM claims WHERE id = $1",
        )
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("cache");
        assert!(
            close(&now, &predicted),
            "claim {claim}\nnow {now}\npredicted {predicted}"
        );
    }
}

// ── the tests ──────────────────────────────────────────────────────────────

/// The whole path: a chain listed backwards, a contradiction, a target with
/// two sources, and a cycle of two claims with no belief of their own that is
/// fed from outside (so only one order can wire it).
#[sqlx::test(migrations = "../../migrations")]
async fn an_applied_plan_is_what_a_fresh_ingest_stores_and_what_the_dry_run_said(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "whole",
        &[
            ('C', '+', 'D'),
            ('B', '+', 'C'),
            ('A', '+', 'B'),
            ('E', '-', 'C'),
            ('2', '+', '1'),
            ('1', '+', '2'),
            ('D', '+', '1'),
        ],
    )
    .await;
    let fresh = beliefs(&pool).await;
    strip_factors(&pool).await;
    let old = beliefs(&pool).await;
    let login = login(&pool).await;

    let before = whole_database(&pool).await;
    let plan = login.plan();
    assert_eq!(
        whole_database(&pool).await,
        before,
        "a dry run changes no row of any table"
    );
    assert_eq!(count(&plan, "factors_to_store"), 7, "{plan}");
    assert_eq!(count(&plan, "claims_whose_belief_moves"), 5, "{plan}");
    assert_eq!(count(&plan, "papers"), 1);
    assert_eq!(count(&plan, "on_a_cycle"), 2);
    // Both cycle claims, and none of the atoms.
    assert_eq!(count(&plan, "source_gains_its_belief_in_this_run"), 2);
    assert_eq!(
        plan["counts"]["by_relationship"],
        json!({"contradicts": 1, "supports": 6})
    );
    assert_eq!(left(&plan), &json!({}), "{plan}");
    // No API server answers here, and the plan says so.
    assert!(plan["belief_modes"]["not_as_the_api"].is_string(), "{plan}");
    for f in plan["factors"].as_array().expect("factors") {
        assert_eq!(id(&f["signer"]), author.agent, "{f}");
    }

    // A session that is read-only refuses the applied run too.
    let digest = plan["plan_digest"].as_str().expect("a digest");
    let refused = login.run(
        Some(READ_ONLY),
        &[
            "wire-document-factors",
            "--apply",
            "--confirm-calibration",
            &CALIBRATION,
            "--confirm-plan",
            digest,
            "--manifest-out",
            p(&scratch("m.jsonl")),
            "--reason",
            "test",
            "--allow-mode-skew",
        ],
    );
    assert_ne!(refused.code, 0, "{}", refused.show());
    assert_same_beliefs(&beliefs(&pool).await, &old, "a refused run");

    let (run, manifest) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(run.stdout.contains("7 factor(s) stored"), "{}", run.show());
    assert_same_beliefs(&beliefs(&pool).await, &fresh, "after the applied run");
    assert_as_predicted(&pool, &plan).await;
    let lines: Vec<Value> = std::fs::read_to_string(&manifest)
        .expect("manifest")
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON"))
        .collect();
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.get("mass_function").is_some())
            .count(),
        7
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'operator.document_factors_wired' AND details->>'reason' = 'test'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 1);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&manifest).expect("stat").permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    // A second run finds nothing, and storing nothing writes nothing.
    let after = whole_database(&pool).await;
    let again = login.plan();
    assert_eq!(count(&again, "factors_to_store"), 0, "{again}");
    let (noop, _) = login.apply(&again, &[]);
    assert_eq!(noop.code, 0, "{}", noop.show());
    assert_eq!(whole_database(&pool).await, after, "a second run");
    login.drop(&pool).await;
}

/// An approval is of one plan: another one with the same counts is refused, and
/// so is one of the same edges with another belief, with nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_that_is_not_the_approved_one_is_refused(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "approved", &[('A', '+', 'B'), ('C', '+', 'D')]).await;
    strip_factors(&pool).await;
    let login = login(&pool).await;
    let end = "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1";
    let resume = "UPDATE edges SET valid_to = NULL WHERE id = $1";
    let (ab, cd) = (
        edge(&pool, "approved", 'A', 'B').await,
        edge(&pool, "approved", 'C', 'D').await,
    );
    change(&pool, end, cd).await;
    let approved = login.plan();
    assert_eq!(edges_of(&approved), std::collections::BTreeSet::from([ab]));
    assert_eq!(approved["plan_digest"], login.plan()["plan_digest"]);
    let refuse = |approved: &Value| {
        let (run, manifest) = login.apply(approved, &[]);
        assert_eq!(run.code, 1, "{}", run.show());
        assert!(
            run.stderr.contains("the plan is not the approved one"),
            "{}",
            run.show()
        );
        assert!(!manifest.exists(), "no manifest for a refused run");
    };

    // The other edge instead: the same counts.
    change(&pool, end, ab).await;
    change(&pool, resume, cd).await;
    let before = whole_database(&pool).await;
    let other = login.plan();
    for key in ["factors_to_store", "claims_whose_belief_moves", "papers"] {
        assert_eq!(count(&approved, key), count(&other, key));
    }
    refuse(&approved);
    assert_eq!(whole_database(&pool).await, before);
    change(&pool, end, cd).await;
    change(&pool, resume, ab).await;

    // The same edge, from another belief.
    let a = claim(&pool, "approved", 'A').await;
    let nudge = |by: &str| format!("UPDATE claims SET belief = belief {by} WHERE id = $1");
    change(&pool, &nudge("- 0.0001"), a).await;
    refuse(&approved);
    change(&pool, &nudge("+ 0.0001"), a).await;

    // The approved plan again.
    let (run, _) = login.apply(&approved, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    login.drop(&pool).await;
}

/// The approval covers the row of each factor, also where the target's cached
/// belief says nothing about it: a factor of a private claim on a public one,
/// and one on a compound. A source whose belief changed and an edge that states
/// another relationship are other plans, although every count and every cached
/// belief is the same.
#[sqlx::test(migrations = "../../migrations")]
async fn an_approval_covers_the_row_of_a_factor_outside_the_cached_belief(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "rows", &[('A', '+', 'B'), ('C', '+', 'D')]).await;
    strip_factors(&pool).await;
    outside_the_cache(&pool, "rows").await;
    let login = login(&pool).await;
    let approved = login.plan();
    assert_eq!(count(&approved, "factors_to_store"), 2, "{approved}");
    assert_eq!(count(&approved, "stored_outside_the_targets_cache"), 1);
    assert_eq!(count(&approved, "stored_on_a_compound"), 1);
    assert_eq!(count(&approved, "claims_whose_belief_moves"), 0);
    for (source, target) in [('A', 'B'), ('C', 'D')] {
        let (from, edge) = (
            claim(&pool, "rows", source).await,
            edge(&pool, "rows", source, target).await,
        );
        for (what, id, now, then) in [
            (
                "belief",
                from,
                "UPDATE claims SET belief = belief - 0.0001 WHERE id = $1",
                "UPDATE claims SET belief = belief + 0.0001 WHERE id = $1",
            ),
            (
                "relationship",
                edge,
                "UPDATE edges SET relationship = 'contradicts' WHERE id = $1",
                "UPDATE edges SET relationship = 'supports' WHERE id = $1",
            ),
        ] {
            change(&pool, now, id).await;
            let other = login.plan();
            for key in [
                "factors_to_store",
                "stored_outside_the_targets_cache",
                "stored_on_a_compound",
                "claims_whose_belief_moves",
            ] {
                assert_eq!(count(&approved, key), count(&other, key), "{source} {what}");
            }
            let (run, _) = login.apply(&approved, &[]);
            assert_eq!(run.code, 1, "{source} {what}: {}", run.show());
            assert!(
                run.stderr.contains("the plan is not the approved one"),
                "{}",
                run.show()
            );
            change(&pool, then, id).await;
        }
    }

    let (run, _) = login.apply(&approved, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    for factor in approved["factors"].as_array().expect("factors") {
        let (masses, strength): (Value, f64) = sqlx::query_as(
            "SELECT masses, source_strength FROM mass_functions \
              WHERE slot_kind = 'edge' AND slot_id = $1",
        )
        .bind(id(&factor["edge"]))
        .fetch_one(&pool)
        .await
        .expect("the row");
        assert!(
            close(&factor["row"]["masses"], &masses)
                && close(&factor["row"]["source_strength"], &json!(strength)),
            "{factor} {masses} {strength}"
        );
    }
    login.drop(&pool).await;
}

/// The same between the applied run's own plan and the write: a factor whose
/// row would not be the planned one is taken back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_factor_whose_row_would_not_be_the_planned_one_is_not_stored(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "rows", &[('A', '+', 'B'), ('C', '+', 'D')]).await;
    strip_factors(&pool).await;
    outside_the_cache(&pool, "rows").await;
    let a = claim(&pool, "rows", 'A').await;
    after_the_plan(
        &pool,
        &format!("UPDATE claims SET belief = belief - 0.0001 WHERE id = '{a}';"),
    )
    .await;
    let login = login(&pool).await;
    let (run, _) = login.apply(&login.plan(), &[]);
    assert_eq!(run.code, 3, "{}", run.show());
    let left = edge(&pool, "rows", 'A', 'B').await;
    assert!(
        run.stdout.contains(&format!(
            "  {left}: it would not store the planned factor now"
        )),
        "{}",
        run.show()
    );
    let stored: Vec<Uuid> =
        sqlx::query_scalar("SELECT slot_id FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_all(&pool)
            .await
            .expect("factors");
    assert_eq!(stored, [edge(&pool, "rows", 'C', 'D').await]);
    login.drop(&pool).await;
}

/// A dry run in a session that may write is refused, before it creates a file.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_needs_a_read_only_session(pool: PgPool) {
    let login = login(&pool).await;
    let file = scratch("plan.json");
    let run = login.run(None, &["wire-document-factors", "--out", p(&file)]);
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(
        run.stderr.contains("default_transaction_read_only=on"),
        "{}",
        run.show()
    );
    assert!(!file.exists());
    login.drop(&pool).await;
}

/// The plan names the calibration it was computed with and does not call it the
/// server's; a file that cannot be loaded is refused, and so is a run that
/// writes, either way, without the digest of the calibration in force.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_names_its_calibration_and_a_writing_run_needs_its_digest(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "calibration", &[('A', '+', 'B')]).await;
    strip_factors(&pool).await;
    let login = login(&pool).await;
    let file = scratch("calibration.toml");
    let shipped = concat!(env!("CARGO_MANIFEST_DIR"), "/../../calibration.toml");
    let shipped = std::fs::read_to_string(shipped).expect("the workspace calibration");
    std::fs::write(&file, format!("{shipped}\n# another file\n")).expect("write");
    assert_eq!(login.plan()["calibration"]["sha256"], CALIBRATION.as_str());
    let out = scratch("plan.json");
    let named = login.run_with(
        Some(READ_ONLY),
        Some(&file),
        &["wire-document-factors", "--out", p(&out)],
    );
    assert_eq!(named.code, 0, "{}", named.show());
    let plan: Value = serde_json::from_slice(&std::fs::read(&out).expect("plan")).expect("JSON");
    let sha256 = plan["calibration"]["sha256"].as_str().expect("a digest");
    assert_ne!(sha256, CALIBRATION.as_str());
    let source = plan["calibration"]["source"].as_str().expect("a source");
    assert!(source.contains(p(&file)), "{source}");
    assert!(
        named
            .stdout
            .contains(&format!("sha256 {sha256}; NOT CHECKED")),
        "{}",
        named.show()
    );

    let absent = scratch("absent.toml");
    let (plan_out, manifest) = (scratch("p.json"), scratch("m.jsonl"));
    let apply = [
        "wire-document-factors",
        "--apply",
        "--confirm-plan",
        "1",
        "--manifest-out",
        p(&manifest),
        "--reason",
        "test",
        "--allow-mode-skew",
    ];
    let reverse = [
        "reverse-document-factors",
        "--manifest",
        p(&manifest),
        "--apply",
        "--reason",
        "test",
        "--allow-mode-skew",
    ];
    let (missing, another) = (
        "--apply needs --confirm-calibration",
        "is not this process's calibration",
    );
    let stated = ["--confirm-calibration", sha256];
    for (calibration, args, why) in [
        (
            Some(absent.as_path()),
            vec!["wire-document-factors", "--out", p(&plan_out)],
            "cannot be loaded",
        ),
        (None, apply.to_vec(), missing),
        (None, reverse.to_vec(), missing),
        (None, [&apply[..], &stated[..]].concat(), another),
        (None, [&reverse[..], &stated[..]].concat(), another),
    ] {
        let refused = login.run_with(Some(READ_ONLY), calibration, &args);
        assert_eq!(refused.code, 1, "{args:?} {}", refused.show());
        assert!(refused.stderr.contains(why), "{args:?} {}", refused.show());
    }
    assert!(!plan_out.exists() && !manifest.exists());
    login.drop(&pool).await;
}

/// Two documents of two agents: stopped after one batch, then finished by a
/// new dry run and apply, the result is the fresh ingests', each factor signed
/// by its own document's agent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_stopped_half_way_is_finished_by_the_next(pool: PgPool) {
    let (one, two) = (author(&pool).await, author(&pool).await);
    let chain = [('C', '+', 'D'), ('B', '+', 'C'), ('A', '+', 'B')];
    ingest(&one, "first", &chain).await;
    ingest(&two, "second", &chain).await;
    let fresh = beliefs(&pool).await;
    strip_factors(&pool).await;
    let login = login(&pool).await;

    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 6, "{plan}");
    assert_eq!(count(&plan, "papers"), 2);
    assert_eq!(
        plan["counts"]["by_recorded_writer"],
        json!({"own_group": 6}),
        "{plan}"
    );
    let (run, _) = login.apply(&plan, &["--max-batches", "1"]);
    assert_eq!(run.code, 3, "{}", run.show());
    assert!(
        run.stdout.contains("STOPPED after --max-batches"),
        "{}",
        run.show()
    );
    let rest = login.plan();
    let open = count(&rest, "factors_to_store");
    assert!(open > 0 && open < 6, "PREMISE: stopped half way: {rest}");
    let (run, _) = login.apply(&rest, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert_same_beliefs(&beliefs(&pool).await, &fresh, "after both runs");
    login.drop(&pool).await;
}

/// Evidence another agent put on a target keeps its row, and the target's
/// belief is the fold of both.
#[sqlx::test(migrations = "../../migrations")]
async fn another_writers_evidence_on_a_target_is_kept(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "evidence", &[('A', '+', 'B'), ('B', '+', 'C')]).await;
    let other = crate::author(&pool).await.agent;
    let target = claim(&pool, "evidence", 'B').await;
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                combination_method, source_strength, evidence_type) \
         SELECT m.claim_id, m.frame_id, $2, '{\"1\": 0.5, \"0,1\": 0.5}'::jsonb, 'manual', 1.0, \
                'testimonial' \
           FROM mass_functions m WHERE m.claim_id = $1 AND m.slot_kind IS NULL LIMIT 1",
    )
    .bind(target)
    .bind(other)
    .execute(&pool)
    .await
    .expect("the other writer's evidence");
    strip_factors(&pool).await;
    let row = |pool: PgPool| async move {
        sqlx::query_scalar::<_, Value>(
            "SELECT to_jsonb(m) FROM mass_functions m WHERE source_agent_id = $1",
        )
        .bind(other)
        .fetch_one(&pool)
        .await
        .expect("the other writer's row")
    };
    let theirs = row(pool.clone()).await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 2, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(row(pool.clone()).await, theirs);
    assert_as_predicted(&pool, &plan).await;
    // The belief is the fold of all rows, theirs included.
    let stored = beliefs(&pool).await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut conn, &viewer, target)
        .await
        .expect("refold");
    assert_same_beliefs(&beliefs(&pool).await, &stored, "a refold of the target");
    let unopposed = claim(&pool, "evidence", 'A').await;
    let belief = |id: Uuid| {
        stored["caches"]
            .as_array()
            .expect("caches")
            .iter()
            .find(|c| id == self::id(&c["id"]))
            .and_then(|c| c["belief"].as_f64())
            .expect("belief")
    };
    assert!(
        belief(target) < belief(unopposed),
        "PREMISE: the opposing evidence is in the fold"
    );
    login.drop(&pool).await;
}

/// Make the first `times` factors stored onto `target` fail as a deadlock's
/// victim does. The sequence counts across rolled-back transactions.
async fn deadlock(pool: &PgPool, target: Uuid, times: i64) {
    for ddl in [
        "CREATE SEQUENCE test_deadlocks".to_string(),
        "GRANT USAGE ON SEQUENCE test_deadlocks TO PUBLIC".to_string(),
        format!(
            "CREATE FUNCTION test_deadlock() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
               IF NEW.slot_kind = 'edge' AND NEW.claim_id = '{target}' \
                  AND nextval('public.test_deadlocks') <= {times} THEN \
                 RAISE EXCEPTION 'deadlock detected' USING ERRCODE = '40P01'; \
               END IF; RETURN NEW; END $$"
        ),
        "CREATE TRIGGER test_deadlock BEFORE INSERT ON mass_functions \
         FOR EACH ROW EXECUTE FUNCTION test_deadlock()"
            .to_string(),
    ] {
        sqlx::query(&ddl).execute(pool).await.expect("test trigger");
    }
}

/// A step that loses a deadlock is repeated and stores what it would have
/// stored; one that never succeeds costs its own edge and those behind it, and
/// nothing is stored from a belief that lacks it. The next run finishes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deadlocked_step_is_repeated_and_a_lost_edge_holds_those_behind_it(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "deadlock",
        &[
            ('A', '+', 'B'),
            ('B', '+', 'C'),
            ('C', '+', 'D'),
            ('E', '+', 'F'),
        ],
    )
    .await;
    let fresh = beliefs(&pool).await;
    strip_factors(&pool).await;
    let login = login(&pool).await;
    let b = claim(&pool, "deadlock", 'B').await;

    // Never succeeds: A -> B is lost, B -> C and C -> D wait, E -> F stands.
    deadlock(&pool, b, 1_000_000).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 4, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 3, "{}", run.show());
    let lost = edge(&pool, "deadlock", 'A', 'B').await;
    assert!(run.stdout.contains("1 factor(s) stored"), "{}", run.show());
    assert!(run.stdout.contains("failed: 1\n"), "{}", run.show());
    assert!(
        run.stdout.contains(&format!("  {lost}: ")) && run.stdout.contains("deadlock detected"),
        "{}",
        run.show()
    );
    assert!(
        run.stdout.contains("left, behind one of those: 2"),
        "{}",
        run.show()
    );
    let stored: Vec<Uuid> =
        sqlx::query_scalar("SELECT slot_id FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_all(&pool)
            .await
            .expect("factors");
    assert_eq!(stored, [edge(&pool, "deadlock", 'E', 'F').await]);

    // Succeeds the third time.
    for sql in [
        "DROP TRIGGER test_deadlock ON mass_functions",
        "DROP FUNCTION test_deadlock()",
        "DROP SEQUENCE test_deadlocks",
    ] {
        sqlx::query(sql).execute(&pool).await.expect("reset");
    }
    deadlock(&pool, b, 2).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 3, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(run.stdout.contains("(2 repeated)"), "{}", run.show());
    assert_same_beliefs(&beliefs(&pool).await, &fresh, "after the repeated step");
    login.drop(&pool).await;
}

async fn team(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'factor team', 'did:epigraph:test-team:' || $1::text, \
                 decode(repeat('ab', 32), 'hex'), 'team')",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

/// Link `agent` to a new human operator.
async fn operated(pool: &PgPool, agent: Uuid) -> Uuid {
    let (human, _) = fixture::seed_human_operator(pool, "document-factors-human").await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("operator link");
    human
}

async fn joins(pool: &PgPool, agent: Uuid, group: Uuid) {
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

/// Run `sql` with `$1` = `id`; it must change something.
async fn change(pool: &PgPool, sql: &str, id: Uuid) {
    let done = sqlx::query(sql).bind(id).execute(pool).await.expect(sql);
    assert!(done.rows_affected() > 0, "PREMISE: {sql}");
}

fn edges_of(plan: &Value) -> std::collections::BTreeSet<Uuid> {
    let factors = plan["factors"].as_array().expect("factors");
    factors.iter().map(|f| id(&f["edge"])).collect()
}

/// The entry of an edge the plan leaves.
fn entry(plan: &Value, edge: Uuid) -> Value {
    let left = plan["left"].as_array().expect("left");
    let found = left.iter().find(|l| id(&l["edge"]) == edge);
    found.unwrap_or_else(|| panic!("{edge} in {plan}")).clone()
}

async fn own(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(pool)
        .await
        .expect("move the claim");
}

/// Each edge the job may not or need not wire is left, counted under its
/// reason, and unchanged by an applied run.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_the_job_leaves_is_counted_under_its_reason(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "held",
        &[
            ('A', '+', 'B'),
            ('B', '+', 'C'),
            ('A', '+', 'D'),
            ('A', '+', 'E'),
            ('A', '+', 'F'),
        ],
    )
    .await;
    // A second document, whose agent is not recorded where the ingest was.
    let unknown = crate::author(&pool).await;
    ingest(&unknown, "untraced", &[('A', '+', 'B')]).await;
    // A bare paragraph that nothing supports.
    let third = crate::author(&pool).await;
    let empty = ingest(&third, "empty", &[('1', '+', 'A'), ('B', '+', 'C')]).await;
    assert!(empty["paper_id"].is_string() || empty.is_object());
    strip_factors(&pool).await;

    // B belongs to a team the agent does not write.
    own(&pool, claim(&pool, "held", 'B').await, team(&pool).await).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(edge(&pool, "held", 'A', 'D').await)
        .execute(&pool)
        .await
        .expect("end the edge");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim(&pool, "held", 'E').await)
        .execute(&pool)
        .await
        .expect("retire");
    // The edge was written after the ingest had ended.
    sqlx::query("UPDATE edges SET created_at = created_at + interval '1 day' WHERE id = $1")
        .bind(edge(&pool, "untraced", 'A', 'B').await)
        .execute(&pool)
        .await
        .expect("move the edge in time");

    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(
        left(&plan),
        &json!({
            "target_not_writable": 1,
            "behind_held": 1,
            "ended_edge": 1,
            "retired_end": 1,
            "ingest_agent_unproven": 1,
            "source_without_belief": 1,
        }),
        "{plan}"
    );
    // Eight edges: one has ended, and one source holds no belief.
    assert_eq!(count(&plan, "in_force_with_a_believed_source"), 6, "{plan}");
    let untraced = entry(&plan, edge(&pool, "untraced", 'A', 'B').await);
    assert_eq!(id(&untraced["likely_agent"]), unknown.agent, "{untraced}");
    assert_eq!(count(&plan, "left_with_one_likely_agent"), 1, "{plan}");
    let expected = std::collections::BTreeSet::from([
        edge(&pool, "held", 'A', 'F').await,
        edge(&pool, "empty", 'B', 'C').await,
    ]);
    assert_eq!(edges_of(&plan), expected);
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    let stored: std::collections::BTreeSet<Uuid> =
        sqlx::query_scalar("SELECT slot_id FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_all(&pool)
            .await
            .expect("factors")
            .into_iter()
            .collect();
    assert_eq!(stored, expected);
    login.drop(&pool).await;
}

/// An edge into another group's claim is wired when the ingesting agent may
/// write there (here only through its human operator), and the row belongs to
/// the claim's group, as a re-ingest by that agent stores it. The reversal
/// retracts every row as its signer and puts the beliefs back; the retracted
/// rows are not stored again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cross_group_factor_belongs_to_the_target_and_a_run_is_reversed(pool: PgPool) {
    let author = author(&pool).await;
    let chain = [('A', '+', 'B'), ('B', '+', 'C'), ('C', '+', 'D')];
    ingest(&author, "groups", &chain).await;
    let team = team(&pool).await;
    let human = operated(&pool, author.agent).await;
    joins(&pool, human, team).await;
    let c = claim(&pool, "groups", 'C').await;
    own(&pool, c, team).await;
    sqlx::query("UPDATE mass_functions SET owner_group_id = $2 WHERE claim_id = $1")
        .bind(c)
        .bind(team)
        .execute(&pool)
        .await
        .expect("its rows go with it");
    strip_factors(&pool).await;
    let old = beliefs(&pool).await;

    // What a re-ingest stores, taken away again.
    ingest(&author, "groups", &chain).await;
    let reingested = beliefs(&pool).await;
    strip_factors(&pool).await;
    assert_same_beliefs(
        &beliefs(&pool).await,
        &old,
        "PREMISE: back to the old state",
    );

    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 3, "{plan}");
    assert_eq!(count(&plan, "across_groups"), 2, "{plan}");
    let (run, manifest) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert_same_beliefs(&beliefs(&pool).await, &reingested, "a re-ingest's rows");
    let group: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM mass_functions WHERE claim_id = $1 AND slot_kind = 'edge'",
    )
    .bind(c)
    .fetch_one(&pool)
    .await
    .expect("the factor");
    assert_eq!(group, team);

    let before = whole_database(&pool).await;
    let reverse = ["reverse-document-factors", "--manifest", p(&manifest)];
    let dry = login.run(Some(READ_ONLY), &reverse);
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("Factors --apply would retract: 3;"),
        "{}",
        dry.show()
    );
    assert_eq!(whole_database(&pool).await, before, "a dry reversal");
    let mut args = reverse.to_vec();
    args.extend([
        "--apply",
        "--reason",
        "undo",
        "--allow-mode-skew",
        "--confirm-calibration",
        &CALIBRATION,
    ]);
    let undone = login.run(None, &args);
    assert_eq!(undone.code, 0, "{}", undone.show());
    assert!(
        undone.stdout.contains("factors retracted: 3;")
            && undone
                .stdout
                .contains("claims whose belief is not the one before the run: 0 of 3"),
        "{}",
        undone.show()
    );
    let now = beliefs(&pool).await;
    assert!(close(&now["caches"], &old["caches"]), "the old beliefs");
    let retracted_by: Vec<Option<Uuid>> =
        sqlx::query_scalar("SELECT retracted_by FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_all(&pool)
            .await
            .expect("retracted rows");
    assert_eq!(retracted_by, vec![Some(author.agent); 3]);
    let again = login.plan();
    assert_eq!(count(&again, "factors_to_store"), 0, "{again}");
    // Repeating the reversal finds every row done.
    let twice = login.run(None, &args);
    assert!(
        twice.stdout.contains("retracted: 0; already retracted: 3;"),
        "{}",
        twice.show()
    );
    login.drop(&pool).await;
}

/// A row of a sealed claim is retracted only with the reason `withheld`: the dry
/// run says how many rows need it, a run with another reason retracts the rest and
/// lists those at the first try, and a run with it retracts them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claims_factor_is_reversed_with_the_fixed_reason_only(pool: PgPool) {
    let author = author(&pool).await;
    let chain = [('A', '+', 'B'), ('B', '+', 'C'), ('C', '+', 'D')];
    ingest(&author, "sealed", &chain).await;
    strip_factors(&pool).await;
    let login = login(&pool).await;
    let (run, manifest) = login.apply(&login.plan(), &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    for end in ['C', 'D'] {
        let sealed = claim(&pool, "sealed", end).await;
        let group: Uuid = sqlx::query_scalar(
            "UPDATE claims SET visibility = 'group' WHERE id = $1 RETURNING owner_group_id",
        )
        .bind(sealed)
        .fetch_one(&pool)
        .await
        .expect("restrict the claim");
        sqlx::query(
            "INSERT INTO group_key_epochs (group_id, epoch, wrapped_key, status) \
             VALUES ($1, 1, '\\x00', 'active') ON CONFLICT DO NOTHING",
        )
        .bind(group)
        .execute(&pool)
        .await
        .expect("key epoch");
        change(
            &pool,
            "INSERT INTO claim_encryption \
                 (claim_id, group_id, epoch, encrypted_content, privacy_tier) \
             SELECT id, owner_group_id, 1, '\\x00', 'fully_private' FROM claims WHERE id = $1",
            sealed,
        )
        .await;
    }

    let dry = ["reverse-document-factors", "--manifest", p(&manifest)];
    let warning = "WARNING: 2 of them are on sealed claims";
    for (reason, warned) in [("", true), ("undo", true), ("withheld", false)] {
        let mut args = dry.to_vec();
        args.extend(["--reason", reason]);
        let run = login.run(Some(READ_ONLY), &args);
        assert_eq!(run.code, 0, "{}", run.show());
        assert_eq!(
            run.stdout.contains(warning),
            warned,
            "{reason}: {}",
            run.show()
        );
    }

    let reverse = |reason: &str| {
        let mut args = dry.to_vec();
        args.extend(["--apply", "--reason", reason, "--allow-mode-skew"]);
        args.extend(["--confirm-calibration", &CALIBRATION]);
        login.run(None, &args)
    };
    let began = std::time::Instant::now();
    let refused = reverse("undo");
    // Tried five times, each of the two would wait three seconds.
    assert!(
        began.elapsed() < std::time::Duration::from_secs(5),
        "tried again"
    );
    assert_eq!(refused.code, 3, "{}", refused.show());
    assert!(
        refused
            .stdout
            .contains("factors retracted: 1; already retracted: 0; never stored: 0; failed: 2")
            && refused.stdout.matches("claim_sealed: ").count() == 2,
        "{}",
        refused.show()
    );
    let rest = reverse("withheld");
    assert_eq!(rest.code, 0, "{}", rest.show());
    assert!(
        rest.stdout
            .contains("factors retracted: 2; already retracted: 1;"),
        "{}",
        rest.show()
    );
    // Nothing is left to retract, so there is nothing to warn about.
    let mut args = dry.to_vec();
    args.extend(["--reason", "undo"]);
    let after = login.run(Some(READ_ONLY), &args);
    assert_eq!(after.code, 0, "{}", after.show());
    assert!(!after.stdout.contains("WARNING"), "{}", after.show());
    login.drop(&pool).await;
}

/// A manifest whose last line was cut off still reverses its run. The line is
/// named, and a factor it may have described is looked for in the database: one
/// that stands is reported and left. A line that is broken elsewhere is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_incomplete_last_manifest_line_does_not_stop_the_reversal(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "torn", &[('A', '+', 'B'), ('C', '+', 'D')]).await;
    strip_factors(&pool).await;
    let old = beliefs(&pool).await;
    let login = login(&pool).await;
    let (run, manifest) = login.apply(&login.plan(), &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    let whole = std::fs::read_to_string(&manifest).expect("manifest");
    let lines: Vec<&str> = whole.lines().collect();
    assert_eq!(lines.len(), 4, "PREMISE: header, two factors, their batch");
    let second: Value = serde_json::from_str(lines[2]).expect("JSON");
    let reverse = |text: &str, apply: bool| {
        std::fs::write(&manifest, text).expect("write");
        let mut args = vec!["reverse-document-factors", "--manifest", p(&manifest)];
        if apply {
            args.extend([
                "--apply",
                "--reason",
                "undo",
                "--allow-mode-skew",
                "--confirm-calibration",
                &CALIBRATION,
            ]);
            login.run(None, &args)
        } else {
            login.run(Some(READ_ONLY), &args)
        }
    };

    let broken = format!("{}\n{{\"batch\n{}\n", lines[0], lines[1]);
    let refused = reverse(&broken, false);
    assert_eq!(refused.code, 1, "{}", refused.show());

    // The second factor's line cut off, although its batch stands.
    let cut = &lines[2][..60];
    let standing = reverse(&format!("{}\n{}\n{cut}", lines[0], lines[1]), false);
    assert_eq!(standing.code, 3, "{}", standing.show());
    for line in [
        format!(":3 is incomplete, cut off while it was written, and was not used: {cut}"),
        "that no line records: 1 (left".to_string(),
        format!(
            "  {} on edge {}",
            id(&second["mass_function"]),
            id(&second["edge"])
        ),
        "Factors --apply would retract: 1;".to_string(),
    ] {
        assert!(
            standing.stdout.contains(&line),
            "{line}\n{}",
            standing.show()
        );
    }

    // The `committed_batch` line cut off: the batch stands, and is recorded.
    let marker = &lines[3][..lines[3].len() - 1];
    let head = lines[..3].join("\n");
    let committed = reverse(&format!("{head}\n{marker}"), false);
    assert_eq!(committed.code, 0, "{}", committed.show());
    for line in [
        "that no line records: 0",
        "Factors --apply would retract: 2;",
    ] {
        assert!(
            committed.stdout.contains(line),
            "{line}\n{}",
            committed.show()
        );
    }

    // A next batch was undone after one whole line and a part of another:
    // nothing of it stands, and the run is reversed.
    let mut lost = second.clone();
    lost["batch"] = json!(2);
    lost["mass_function"] = json!(Uuid::new_v4());
    let undone = reverse(&format!("{whole}{lost}\n{{\"batch\":2,\"mass_func"), true);
    assert_eq!(undone.code, 0, "{}", undone.show());
    for line in [
        ":6 is incomplete",
        "that no line records: 0",
        "factors retracted: 2;",
        "never stored: 1;",
    ] {
        assert!(undone.stdout.contains(line), "{line}\n{}", undone.show());
    }
    let now = beliefs(&pool).await;
    assert!(close(&now["caches"], &old["caches"]), "the old beliefs");
    login.drop(&pool).await;
}

/// An agent signs only an edge that its own session is recorded to have
/// written while its ingest was open, or that shares an exact instant with a
/// trace of it. Any other edge of the same moments is left, under what is
/// missing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_another_session_may_have_written_is_not_signed(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "writers",
        &[('A', '+', 'B'), ('C', '+', 'D'), ('E', '+', 'F')],
    )
    .await;
    let unmarked = crate::author(&pool).await;
    ingest(&unmarked, "unmarked", &[('A', '+', 'B')]).await;
    strip_factors(&pool).await;

    let foreign = edge(&pool, "writers", 'A', 'B').await;
    let stranger = crate::author(&pool).await.agent;
    sqlx::query(
        "UPDATE edges SET writer_group_id = \
            (SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $2::text) \
          WHERE id = $1",
    )
    .bind(foreign)
    .bind(stranger)
    .execute(&pool)
    .await
    .expect("another writer");
    let recorded: Option<Uuid> =
        sqlx::query_scalar("SELECT writer_group_id FROM edges WHERE id = $1")
            .bind(foreign)
            .fetch_one(&pool)
            .await
            .expect("the writer");
    assert!(recorded.is_some(), "PREMISE: the stranger has a home group");
    let nobody = edge(&pool, "writers", 'C', 'D').await;
    change(
        &pool,
        "UPDATE edges SET writer_group_id = NULL WHERE id = $1",
        nobody,
    )
    .await;
    let unnamed = edge(&pool, "unmarked", 'A', 'B').await;
    change(
        &pool,
        "UPDATE edges SET properties = properties - 'ingest_written' \
          WHERE relationship = 'asserts' AND target_id = $1",
        claim(&pool, "unmarked", 'A').await,
    )
    .await;

    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(
        left(&plan),
        &json!({
            "ingest_writer_differs": 1,
            "ingest_writer_unrecorded": 1,
            "ingest_unmarked": 1,
        }),
        "{plan}"
    );
    for (edge, why, likely) in [
        (foreign, "ingest_writer_differs", author.agent),
        (nobody, "ingest_writer_unrecorded", author.agent),
        (unnamed, "ingest_unmarked", unmarked.agent),
    ] {
        let entry = entry(&plan, edge);
        assert_eq!(entry["reason"], why, "{entry}");
        assert_eq!(id(&entry["likely_agent"]), likely, "{entry}");
    }
    let intact = edge(&pool, "writers", 'E', 'F').await;
    assert_eq!(edges_of(&plan), std::collections::BTreeSet::from([intact]));

    // A legacy re-own writes the column from the signing key, so for an edge
    // older than its last run the column proves nothing.
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('edges.legacy_signer_reown', NULL, true, '{}')",
    )
    .execute(&pool)
    .await
    .expect("a re-own's record");
    let plan = login.plan();
    assert_eq!(
        left(&plan),
        &json!({"ingest_writer_unrecorded": 3, "ingest_unmarked": 1}),
        "{plan}"
    );
    login.drop(&pool).await;
}

/// Make A private, so that its factor does not enter the public B's cached
/// belief, and D a compound, whose cached belief no factor moves.
async fn outside_the_cache(pool: &PgPool, tag: &str) {
    change(
        pool,
        "UPDATE claims SET visibility = 'group' WHERE id = $1",
        claim(pool, tag, 'A').await,
    )
    .await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(claim(pool, tag, 'D').await)
    .bind(claim(pool, tag, '2').await)
    .execute(pool)
    .await
    .expect("a part of D");
}

/// Take a claim's belief rows and belief away, as an ingest left it whose
/// belief half was lost.
async fn unbelieve(pool: &PgPool, claim: Uuid) {
    change(
        pool,
        "DELETE FROM mass_functions WHERE claim_id = $1",
        claim,
    )
    .await;
    change(pool, "DELETE FROM claim_frames WHERE claim_id = $1", claim).await;
    change(
        pool,
        "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL, \
                open_world_mass = 0, belief_frame_id = NULL WHERE id = $1",
        claim,
    )
    .await;
}

/// The cached beliefs of `claims`, as [`beliefs`] gives them.
fn caches_of(beliefs: &Value, claims: &[Uuid]) -> Vec<Value> {
    let all = beliefs["caches"].as_array().expect("caches");
    let mine = all.iter().filter(|c| claims.contains(&id(&c["id"])));
    mine.cloned().collect()
}

/// An atom without its own belief row takes no factor and gives none, so every
/// belief the run moves is the fresh ingest's. The next ingest of the document
/// stores the row and the factors behind it, and the whole document is then
/// the fresh ingest's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_atom_without_its_own_row_is_left_to_the_next_ingest(pool: PgPool) {
    let author = author(&pool).await;
    let document = [
        ('A', '+', 'B'),
        ('B', '+', 'C'),
        ('C', '+', 'D'),
        ('E', '+', 'F'),
    ];
    ingest(&author, "rowless", &document).await;
    let fresh = beliefs(&pool).await;
    strip_factors(&pool).await;
    unbelieve(&pool, claim(&pool, "rowless", 'B').await).await;
    let old = beliefs(&pool).await;

    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(
        left(&plan),
        &json!({"atom_without_own_row": 2, "behind_held": 1}),
        "{plan}"
    );
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(
        run.stdout
            .contains("atom_without_own_row: repaired by ingesting the document again"),
        "{}",
        run.show()
    );
    let now = beliefs(&pool).await;
    let f = [claim(&pool, "rowless", 'F').await];
    assert!(
        close(&json!(caches_of(&now, &f)), &json!(caches_of(&fresh, &f))),
        "the claim the run moved holds the fresh ingest's belief"
    );
    let mut others = Vec::new();
    for atom in ['A', 'B', 'C', 'D', 'E'] {
        others.push(claim(&pool, "rowless", atom).await);
    }
    assert_eq!(
        caches_of(&now, &others),
        caches_of(&old, &others),
        "no other belief moved"
    );

    ingest(&author, "rowless", &document).await;
    assert_same_beliefs(&beliefs(&pool).await, &fresh, "after the next ingest");
    assert_eq!(count(&login.plan(), "factors_to_store"), 0);
    login.drop(&pool).await;
}

/// A claim that records no level an ingest writes may be an atom. Without a
/// belief row of its own it is left, under its own reason, with the edges
/// behind it; with one, or as a compound level, nothing is missing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_records_no_level_and_no_row_is_left(pool: PgPool) {
    let author = author(&pool).await;
    let document = [
        ('A', '+', 'B'),
        ('B', '+', 'C'),
        ('C', '+', 'D'),
        ('E', '+', 'F'),
        ('E', '+', '1'),
    ];
    ingest(&author, "level", &document).await;
    strip_factors(&pool).await;
    let b = claim(&pool, "level", 'B').await;
    unbelieve(&pool, b).await;
    let no_level = "UPDATE claims SET properties = properties - 'level' WHERE id = $1";
    // F has no level either, but it has its row.
    change(&pool, no_level, claim(&pool, "level", 'F').await).await;
    let mut wired = std::collections::BTreeSet::new();
    for end in ['F', '1'] {
        wired.insert(edge(&pool, "level", 'E', end).await);
    }

    let login = login(&pool).await;
    for level in [
        no_level,
        "UPDATE claims SET properties = properties || '{\"level\": null}' WHERE id = $1",
        "UPDATE claims SET properties = properties || '{\"level\": 4}' WHERE id = $1",
    ] {
        change(&pool, level, b).await;
        let plan = login.plan();
        assert_eq!(
            left(&plan),
            &json!({"claim_level_unknown": 2, "behind_held": 1}),
            "{level}: {plan}"
        );
        assert_eq!(edges_of(&plan), wired, "{level}");
    }
    let plan = login.plan();
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(
        run.stdout.contains("claim_level_unknown: "),
        "{}",
        run.show()
    );
    login.drop(&pool).await;
}

/// A row of its own that was retracted is one: no ingest stores it again, so
/// the atom's edges are wired.
#[sqlx::test(migrations = "../../migrations")]
async fn an_atom_whose_own_row_was_retracted_is_not_waited_for(pool: PgPool) {
    let author = author(&pool).await;
    let document = [('A', '+', 'B'), ('B', '+', 'C')];
    ingest(&author, "retracted", &document).await;
    strip_factors(&pool).await;
    let b = claim(&pool, "retracted", 'B').await;
    change(
        &pool,
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = source_agent_id, \
                retract_reason = 'test' WHERE claim_id = $1",
        b,
    )
    .await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(left(&plan), &json!({}), "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    let stored = beliefs(&pool).await;
    ingest(&author, "retracted", &document).await;
    assert_same_beliefs(&beliefs(&pool).await, &stored, "a re-ingest adds nothing");
    login.drop(&pool).await;
}

/// An operator's group is recorded for all of its agents and for itself. In a
/// time window alone it does not say which of them wrote an edge, so the edge
/// is left, whoever ingested the document; at the ingest's exact instant the
/// agent is named, and the edge is wired.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_under_a_group_several_agents_write_under_is_left(pool: PgPool) {
    let (first, sibling) = (author(&pool).await, author(&pool).await);
    let human = operated(&pool, first.agent).await;
    let alone = author(&pool).await;
    let operator = author(&pool).await;
    fixture::make_human_operator(&pool, operator.agent).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for (agent, acts_for) in [
        (sibling.agent, human),
        (crate::author(&pool).await.agent, operator.agent),
    ] {
        epigraph_db::AgentRepository::link_operator(&mut conn, agent, acts_for)
            .await
            .expect("operator link");
    }
    drop(conn);
    let two = [('A', '+', 'B'), ('C', '+', 'D')];
    ingest(&first, "shared", &two).await;
    ingest(&operator, "operator", &two[..1]).await;
    ingest(&alone, "alone", &two[..1]).await;
    ingest(&sibling, "sibling", &two[..1]).await;
    strip_factors(&pool).await;

    // C -> D is the sibling's own later link, inside a window that a stamp two
    // days on closes: its record is the one the first agent's edges carry.
    let later = edge(&pool, "shared", 'C', 'D').await;
    let writers: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT writer_group_id) FROM edges WHERE id = ANY($1)")
            .bind([later, edge(&pool, "sibling", 'A', 'B').await])
            .fetch_one(&pool)
            .await
            .expect("writers");
    assert_eq!(writers, 1, "PREMISE: siblings record one group");
    change(
        &pool,
        "UPDATE edges SET created_at = created_at + interval '1 day' WHERE id = $1",
        later,
    )
    .await;
    let a = claim(&pool, "shared", 'A').await;
    change(
        &pool,
        "UPDATE edges SET created_at = created_at + interval '2 days' \
          WHERE relationship = 'processed_by' AND source_id IN \
                (SELECT source_id FROM edges WHERE relationship = 'asserts' AND target_id = $1)",
        a,
    )
    .await;

    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(left(&plan), &json!({"ingest_writer_shared": 4}), "{plan}");
    for (tag, agent) in [("shared", first.agent), ("operator", operator.agent)] {
        let entry = entry(&plan, edge(&pool, tag, 'A', 'B').await);
        assert_eq!(id(&entry["likely_agent"]), agent, "{entry}");
    }
    assert_eq!(
        edges_of(&plan),
        std::collections::BTreeSet::from([edge(&pool, "alone", 'A', 'B').await])
    );

    // The first agent's own edge at the instant of its ingest's `asserts` row.
    let named = edge(&pool, "shared", 'A', 'B').await;
    change(
        &pool,
        "UPDATE edges e SET created_at = (SELECT max(a.created_at) FROM edges a \
            WHERE a.relationship = 'asserts' AND a.source_type = 'paper' \
              AND a.target_id IN (e.source_id, e.target_id)) WHERE e.id = $1",
        named,
    )
    .await;
    let plan = login.plan();
    assert!(edges_of(&plan).contains(&named), "{plan}");
    assert_eq!(
        plan["counts"]["by_recorded_writer"],
        json!({"operator_group": 1, "own_group": 1}),
        "{plan}"
    );
    login.drop(&pool).await;
}

/// The oldest documents: every row of the ingest at one instant, no marker, no
/// recorded writer, no ingest record. The stamp of that instant names the
/// agent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_document_whose_rows_share_one_unmarked_instant_is_wired(pool: PgPool) {
    let author = author(&pool).await;
    let chain = [('C', '+', 'D'), ('B', '+', 'C'), ('A', '+', 'B')];
    ingest(&author, "instant", &chain).await;
    let fresh = beliefs(&pool).await;
    strip_factors(&pool).await;
    for sql in [
        "UPDATE edges SET created_at = (SELECT min(created_at) FROM edges), signature = NULL, \
                signer_id = NULL, content_hash = NULL, writer_group_id = NULL, \
                properties = properties - 'ingest_written'",
        "DELETE FROM paper_ingest_records",
    ] {
        sqlx::query(sql).execute(&pool).await.expect(sql);
    }
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 3, "{plan}");
    assert_eq!(
        plan["counts"]["by_signer_proof"],
        json!({"processed_by": 3}),
        "{plan}"
    );
    assert_eq!(
        plan["counts"]["by_recorded_writer"],
        json!({"unrecorded": 3}),
        "{plan}"
    );
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert_same_beliefs(&beliefs(&pool).await, &fresh, "after the applied run");
    login.drop(&pool).await;
}

/// On edges older than the last legacy re-own, the instant still names the
/// agent where the recorded writer is the agent's or absent; a writer that is
/// recorded as another's still leaves the edge.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_of_the_ingests_instant_with_another_writer_is_left_after_a_reown(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "reowned",
        &[('A', '+', 'B'), ('C', '+', 'D'), ('E', '+', 'F')],
    )
    .await;
    strip_factors(&pool).await;
    let (own, foreign, nobody) = (
        edge(&pool, "reowned", 'A', 'B').await,
        edge(&pool, "reowned", 'C', 'D').await,
        edge(&pool, "reowned", 'E', 'F').await,
    );
    let group = team(&pool).await;
    for sql in [
        "UPDATE edges SET created_at = (SELECT min(created_at) FROM edges), signature = NULL, \
                signer_id = NULL, content_hash = NULL, \
                properties = properties - 'ingest_written'"
            .to_string(),
        "DELETE FROM paper_ingest_records".to_string(),
        format!("UPDATE edges SET writer_group_id = '{group}' WHERE id = '{foreign}'"),
        format!("UPDATE edges SET writer_group_id = NULL WHERE id = '{nobody}'"),
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('edges.legacy_signer_reown', NULL, true, '{}')"
            .to_string(),
    ] {
        sqlx::query(&sql).execute(&pool).await.expect(&sql);
    }
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(left(&plan), &json!({"ingest_writer_differs": 1}), "{plan}");
    assert_eq!(id(&entry(&plan, foreign)["likely_agent"]), author.agent);
    assert_eq!(
        edges_of(&plan),
        std::collections::BTreeSet::from([own, nobody])
    );
    assert_eq!(
        plan["counts"]["by_recorded_writer"],
        json!({"own_group": 1, "unrecorded": 1}),
        "{plan}"
    );
    login.drop(&pool).await;
}

/// A second ingest at a pipeline version already stamped leaves no stamp of
/// its own, so its edges are left for a decision, with the agent it was likely.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_of_an_unstamped_second_ingest_is_left_with_its_likely_agent(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "twice", &[('A', '+', 'B')]).await;
    ingest(&author, "twice", &[('A', '+', 'B'), ('B', '+', 'C')]).await;
    strip_factors(&pool).await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(left(&plan), &json!({"ingest_agent_unproven": 1}), "{plan}");
    let second = entry(&plan, edge(&pool, "twice", 'B', 'C').await);
    assert_eq!(id(&second["likely_agent"]), author.agent, "{second}");
    let first = edge(&pool, "twice", 'A', 'B').await;
    assert_eq!(edges_of(&plan), std::collections::BTreeSet::from([first]));
    login.drop(&pool).await;
}

/// Run `sql` between an applied run's plan and its first factor: the run's
/// audit row is its first write after the plan.
async fn after_the_plan(pool: &PgPool, sql: &str) {
    for ddl in [
        format!(
            "CREATE FUNCTION test_after_the_plan() RETURNS trigger LANGUAGE plpgsql \
               SECURITY DEFINER SET search_path = public AS $$ BEGIN \
               IF NEW.event_type = 'operator.document_factors_wired' THEN {sql} END IF; \
               RETURN NEW; END $$"
        ),
        "CREATE TRIGGER test_after_the_plan AFTER INSERT ON security_events \
         FOR EACH ROW EXECUTE FUNCTION test_after_the_plan()"
            .to_string(),
    ] {
        sqlx::query(&ddl).execute(pool).await.expect("test trigger");
    }
}

/// An edge that ended, or whose target was retired or moved to another group,
/// since the plan was read is left.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_that_changed_since_the_plan_is_left(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "changed",
        &[('A', '+', 'B'), ('C', '+', 'D'), ('E', '+', 'F')],
    )
    .await;
    strip_factors(&pool).await;
    // The agent may write the group F moves to: only the move itself counts.
    let group = team(&pool).await;
    joins(&pool, author.agent, group).await;
    let (ended, retired, moved) = (
        edge(&pool, "changed", 'A', 'B').await,
        edge(&pool, "changed", 'C', 'D').await,
        edge(&pool, "changed", 'E', 'F').await,
    );
    let (d, f) = (
        claim(&pool, "changed", 'D').await,
        claim(&pool, "changed", 'F').await,
    );
    after_the_plan(
        &pool,
        &format!(
            "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = '{ended}'; \
             UPDATE claims SET is_current = false WHERE id = '{d}'; \
             UPDATE claims SET owner_group_id = '{group}' WHERE id = '{f}';"
        ),
    )
    .await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 3, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 3, "{}", run.show());
    for line in [
        "left, changed since the plan: 3".to_string(),
        format!("  {ended}: the edge has ended or was changed"),
        format!("  {retired}: one of its claims was retired"),
        format!("  {moved}: the target belongs to another group"),
    ] {
        assert!(run.stdout.contains(&line), "{line}\n{}", run.show());
    }
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_one(&pool)
            .await
            .expect("factors");
    assert_eq!(stored, 0);
    login.drop(&pool).await;
}

/// A factor that would give its claim another belief than the approved one,
/// because evidence arrived after the plan was read, is not stored; nor is one
/// behind it. The next plan takes them up.
#[sqlx::test(migrations = "../../migrations")]
async fn a_factor_that_would_not_give_the_planned_belief_is_not_stored(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "planned",
        &[('A', '+', 'B'), ('B', '+', 'C'), ('E', '+', 'F')],
    )
    .await;
    strip_factors(&pool).await;
    let other = crate::author(&pool).await.agent;
    let b = claim(&pool, "planned", 'B').await;
    after_the_plan(
        &pool,
        &format!(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                    combination_method, source_strength, evidence_type) \
             SELECT m.claim_id, m.frame_id, '{other}', '{{\"1\": 0.5, \"0,1\": 0.5}}'::jsonb, \
                    'manual', 1.0, 'testimonial' \
               FROM mass_functions m WHERE m.claim_id = '{b}' AND m.slot_kind IS NULL LIMIT 1;"
        ),
    )
    .await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 3, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 3, "{}", run.show());
    let left = edge(&pool, "planned", 'A', 'B').await;
    for line in [
        format!("  {left}: it would not give claim {b} the planned belief now"),
        "left, behind one of those: 1".to_string(),
    ] {
        assert!(run.stdout.contains(&line), "{line}\n{}", run.show());
    }
    let stored: Vec<Uuid> =
        sqlx::query_scalar("SELECT slot_id FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_all(&pool)
            .await
            .expect("factors");
    assert_eq!(stored, [edge(&pool, "planned", 'E', 'F').await]);

    sqlx::query("DROP TRIGGER test_after_the_plan ON security_events")
        .execute(&pool)
        .await
        .expect("reset");
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 2, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 0, "{}", run.show());
    assert_as_predicted(&pool, &plan).await;
    login.drop(&pool).await;
}

/// An edge whose effect the plan cannot state is left, with those behind it:
/// into a claim assigned another hypothesis of the frame, or into a hypothesis,
/// whose evidence is filed on another frame. One that became so since the plan
/// is left by the run.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_whose_effect_cannot_be_stated_is_left(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "unstated",
        &[
            ('A', '+', 'B'),
            ('B', '+', 'C'),
            ('A', '+', 'D'),
            ('E', '+', 'F'),
        ],
    )
    .await;
    strip_factors(&pool).await;
    let assign = "UPDATE claim_frames SET hypothesis_index = 1 WHERE claim_id = $1";
    change(&pool, assign, claim(&pool, "unstated", 'B').await).await;
    change(
        &pool,
        "UPDATE claims SET properties = properties || '{\"hypothesis_status\": \"active\"}' \
          WHERE id = $1",
        claim(&pool, "unstated", 'D').await,
    )
    .await;
    sqlx::query(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('hypothesis_assessment', ARRAY['true', 'false'])",
    )
    .execute(&pool)
    .await
    .expect("the hypothesis frame");
    let f = claim(&pool, "unstated", 'F').await;
    after_the_plan(&pool, &assign.replace("$1", &format!("'{f}'; "))).await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(
        left(&plan),
        &json!({"not_predicted": 2, "behind_held": 1}),
        "{plan}"
    );
    let last = edge(&pool, "unstated", 'E', 'F').await;
    assert_eq!(edges_of(&plan), std::collections::BTreeSet::from([last]));
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 3, "{}", run.show());
    assert!(
        run.stdout.contains(&format!(
            "  {last}: the target's evidence is filed on another frame now"
        )),
        "{}",
        run.show()
    );
    login.drop(&pool).await;
}

/// A batch whose transaction could not be stamped as the signer stores nothing
/// and is repeated: here the first read of the agent's groups in a transaction
/// that may write fails, which the stamp answers by leaving no principal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_that_is_not_stamped_as_its_signer_is_undone(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "stamped", &[('A', '+', 'B')]).await;
    let fresh = beliefs(&pool).await;
    strip_factors(&pool).await;
    for ddl in [
        "CREATE SEQUENCE test_group_reads",
        "GRANT USAGE, SELECT ON SEQUENCE test_group_reads TO PUBLIC",
        "ALTER FUNCTION public.epigraph_readable_teams(uuid) RENAME TO test_readable_teams",
        "CREATE FUNCTION public.epigraph_readable_teams(p_agent uuid) \
           RETURNS TABLE (group_id uuid, via text) LANGUAGE plpgsql AS $$ BEGIN \
           IF current_setting('transaction_read_only') = 'off' \
              AND nextval('public.test_group_reads') = 1 THEN \
             RAISE EXCEPTION 'the groups cannot be read'; \
           END IF; \
           RETURN QUERY SELECT * FROM public.test_readable_teams(p_agent); END $$",
    ] {
        sqlx::query(ddl).execute(&pool).await.expect(ddl);
    }
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 1, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    let reads: i64 = sqlx::query_scalar("SELECT last_value FROM test_group_reads")
        .fetch_one(&pool)
        .await
        .expect("reads");
    assert!(reads > 1, "PREMISE: a read failed");
    assert_eq!(run.code, 0, "{}", run.show());
    assert!(run.stdout.contains("(1 repeated)"), "{}", run.show());
    assert_same_beliefs(&beliefs(&pool).await, &fresh, "after the repeated batch");
    login.drop(&pool).await;
}

/// The agent's rights are asked again when a factor is stored: a source it may
/// no longer read, or a target it may no longer write, since the plan was
/// read, leaves the edge.
#[sqlx::test(migrations = "../../migrations")]
async fn rights_that_ended_since_the_plan_leave_the_edge(pool: PgPool) {
    let author = author(&pool).await;
    ingest(
        &author,
        "rights",
        &[('A', '+', 'B'), ('C', '+', 'D'), ('E', '+', 'F')],
    )
    .await;
    strip_factors(&pool).await;
    let (theirs, shared) = (team(&pool).await, team(&pool).await);
    joins(&pool, author.agent, shared).await;
    let (a, d) = (
        claim(&pool, "rights", 'A').await,
        claim(&pool, "rights", 'D').await,
    );
    own(&pool, d, shared).await;
    after_the_plan(
        &pool,
        &format!(
            "UPDATE claims SET visibility = 'group', owner_group_id = '{theirs}' WHERE id = '{a}'; \
             UPDATE group_memberships SET revoked_at = now() WHERE group_id = '{shared}';"
        ),
    )
    .await;
    let login = login(&pool).await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 3, "{plan}");
    let (run, _) = login.apply(&plan, &[]);
    assert_eq!(run.code, 3, "{}", run.show());
    let (unread, unwritten) = (
        edge(&pool, "rights", 'A', 'B').await,
        edge(&pool, "rights", 'C', 'D').await,
    );
    for line in [
        "left, changed since the plan: 2".to_string(),
        format!("  {unread}: source_not_readable"),
        format!("  {unwritten}: target_not_writable"),
    ] {
        assert!(run.stdout.contains(&line), "{line}\n{}", run.show());
    }
    let stored: Vec<Uuid> =
        sqlx::query_scalar("SELECT slot_id FROM mass_functions WHERE slot_kind = 'edge'")
            .fetch_all(&pool)
            .await
            .expect("factors");
    assert_eq!(stored, [edge(&pool, "rights", 'E', 'F').await]);
    login.drop(&pool).await;
}

/// What the run reaches beyond the targets it stores onto is counted: other
/// papers, factors already taken from a claim it moves, compounds above, and
/// atoms an older repair stored without their methodology weight.
#[sqlx::test(migrations = "../../migrations")]
async fn what_a_run_reaches_beyond_its_targets_is_counted(pool: PgPool) {
    let author = author(&pool).await;
    ingest(&author, "reach", &[('A', '+', 'B'), ('B', '+', 'C')]).await;
    let kept: Value = sqlx::query_scalar(
        "SELECT to_jsonb(m) FROM mass_functions m WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge(&pool, "reach", 'B', 'C').await)
    .fetch_one(&pool)
    .await
    .expect("the factor of B -> C");
    strip_factors(&pool).await;
    let login = login(&pool).await;
    assert_eq!(
        login.plan()["counts"]["reach"],
        json!({
            "moved_claims_in_other_papers": 0,
            "existing_factors_from_moved_claims": 0,
            "claims_holding_them": 0,
            "compounds_above_moved_claims": 1,
            "atoms_with_unweighted_mass": 0,
        })
    );

    // B -> C has its factor already.
    sqlx::query(
        "INSERT INTO mass_functions SELECT * FROM jsonb_populate_record(NULL::mass_functions, $1)",
    )
    .bind(&kept)
    .execute(&pool)
    .await
    .expect("put the factor back");
    // Another paper asserts B.
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title) VALUES ('10.9999/document-factors-other', 'Other') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("another paper");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'paper', $2, 'claim', 'asserts')",
    )
    .bind(paper)
    .bind(claim(&pool, "reach", 'B').await)
    .execute(&pool)
    .await
    .expect("its asserts edge");
    // A's mass is its confidence, with the weight beside it.
    change(
        &pool,
        "UPDATE mass_functions m SET source_strength = 0.75, \
                masses = jsonb_build_object('0', c.truth_value / 0.75, \
                                            '0,1', 1 - c.truth_value / 0.75) \
           FROM claims c WHERE c.id = m.claim_id AND m.claim_id = $1 AND m.slot_kind IS NULL",
        claim(&pool, "reach", 'A').await,
    )
    .await;
    let plan = login.plan();
    assert_eq!(count(&plan, "factors_to_store"), 1, "{plan}");
    assert_eq!(
        plan["counts"]["reach"],
        json!({
            "moved_claims_in_other_papers": 1,
            "existing_factors_from_moved_claims": 1,
            "claims_holding_them": 1,
            "compounds_above_moved_claims": 1,
            "atoms_with_unweighted_mass": 1,
        }),
        "{plan}"
    );
    login.drop(&pool).await;
}
