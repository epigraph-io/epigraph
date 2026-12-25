//! The read-only census of agent assessments by model
//! (`model_dependence_census`, backlog c308b118).
//!
//! Every assessment here is 0.8 on TRUE, which the served profile weights at
//! 0.6: one is worth Bel 0.48 and two independent ones 1 - 0.52^2 = 0.7296.
//! So a claim's Bel under a candidate says whether its two assessments were
//! grouped. The world holds one claim per case; [`seed`] says what each is.
//!
//! The read-only half: `transaction_read_only` is read inside the census's
//! transaction, and every table the census reads is byte-identical before and
//! after it. The binary is driven end to end too.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::path::Path;
use std::process::Command;

use epigraph_cli::model_dependence_census::{
    run_read_only, Cause, ModelSource, Options, Report, Tally, VARIANTS,
};
use epigraph_db::{AgentRepository, BbaSlot, MassFunctionRepository};
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_model_dependence_census");

const ONE: f64 = 0.48;
const TWO: f64 = 0.7296;

/// An agent whose profile declares `model`.
async fn agent(pool: &PgPool, label: &str, model: Option<&str>) -> Uuid {
    let (id, _) = viewer_fixture::seed_agent_with_group(pool, &format!("c308b118 {label}")).await;
    if let Some(model) = model {
        sqlx::query(
            "UPDATE agents SET properties = coalesce(properties, '{}'::jsonb) \
                    || jsonb_build_object('llm_model', $2::text) \
              WHERE id = $1",
        )
        .bind(id)
        .bind(model)
        .execute(pool)
        .await
        .expect("declare a model");
    }
    id
}

/// A recorded start of `agent` on `model`, last seen `days` ago.
async fn attest(pool: &PgPool, agent: Uuid, model: &str, days: i32) {
    sqlx::query(
        "INSERT INTO agent_prompt_snapshots \
             (agent_id, context_key, model, prompt_hash, in_prompt, first_seen, last_seen, \
              parts_key) \
         VALUES ($1, $2, $2, $3, '{}'::jsonb, now() - make_interval(days => $4), \
                 now() - make_interval(days => $4), \
                 public.epigraph_prompt_parts_key('{}', '{}', '{}', '{}'))",
    )
    .bind(agent)
    .bind(model)
    .bind(blake3::hash(model.as_bytes()).to_hex().to_string())
    .bind(days)
    .execute(pool)
    .await
    .expect("seed a recorded start");
}

struct Seeder<'a> {
    pool: &'a PgPool,
    frame: Uuid,
}

impl Seeder<'_> {
    async fn claim(&self, author: Uuid, label: &str) -> Uuid {
        viewer_fixture::seed_public_claim(self.pool, author, &format!("c308b118 {label}")).await
    }

    async fn bba(&self, claim: Uuid, agent: Uuid, evidence_type: &str, slot: BbaSlot) -> Uuid {
        MassFunctionRepository::store_in_slot(
            self.pool,
            claim,
            self.frame,
            Some(agent),
            slot,
            &serde_json::json!({"0": 0.8, "0,1": 0.2}),
            None,
            None,
            None,
            Some(evidence_type),
            "unknown",
            None,
        )
        .await
        .expect("seed a BBA")
    }

    async fn assess(&self, claim: Uuid, agent: Uuid) -> Uuid {
        self.bba(
            claim,
            agent,
            "agent_assessment",
            BbaSlot::Evidence(Uuid::new_v4()),
        )
        .await
    }

    /// A claim that each of `agents` assesses once.
    async fn assessed(&self, label: &str, agents: &[Uuid]) -> Uuid {
        let claim = self.claim(agents[0], label).await;
        for &a in agents {
            self.assess(claim, a).await;
        }
        claim
    }
}

struct World {
    /// Two models of one vendor.
    same_vendor: Uuid,
    /// One model under two spellings.
    same_model: Uuid,
    /// Two vendors.
    apart: Uuid,
    /// A known model and an agent with none recorded.
    unknown: Uuid,
    /// Two vendors as declared, one as attested.
    attested: Uuid,
    /// One agent, two assessments.
    one_agent: Uuid,
    /// Two agents of one human, on one model: folded as one already.
    siblings: Uuid,
    /// One assessment beside a measurement.
    single: Uuid,
}

async fn seeder(pool: &PgPool) -> Seeder<'_> {
    let frame = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('binary_truth', ARRAY['TRUE','FALSE']::text[]) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("frame");
    Seeder { pool, frame }
}

/// Two agents on `models` that act for one human.
async fn siblings(pool: &PgPool, label: &str, models: [&str; 2]) -> [Uuid; 2] {
    let (human, _) = viewer_fixture::seed_human_operator(pool, &format!("c308b118 {label}")).await;
    let mut out = [Uuid::nil(); 2];
    let mut conn = pool.acquire().await.expect("a connection");
    for (i, model) in models.into_iter().enumerate() {
        out[i] = agent(pool, &format!("{label} {i}"), Some(model)).await;
        AgentRepository::link_operator(&mut conn, out[i], human)
            .await
            .expect("link the agent to its human");
    }
    out
}

async fn seed(pool: &PgPool) -> World {
    let s = seeder(pool).await;
    let opus = agent(pool, "opus", Some("claude-opus-4-6")).await;
    let routed = agent(
        pool,
        "routed",
        Some("us.anthropic.claude-opus-4-6-v1:0[1m]"),
    )
    .await;
    let sonnet = agent(pool, "sonnet", Some("claude-sonnet-4-6")).await;
    let gpt = agent(pool, "gpt", Some("gpt-5")).await;
    let silent = agent(pool, "silent", None).await;
    // Declares one vendor; its latest recorded start is another's.
    let differs = agent(pool, "differs", Some("gpt-5")).await;
    attest(pool, differs, "gemini-3", 9).await;
    attest(pool, differs, "claude-opus-4-6", 1).await;

    let siblings = siblings(pool, "human", ["claude-opus-4-6"; 2]).await;

    let single = s.assessed("single", &[opus]).await;
    s.bba(single, gpt, "empirical", BbaSlot::Evidence(Uuid::new_v4()))
        .await;

    // Neither of these is counted: a retracted second assessment, and a
    // claim that is no longer current.
    let retracted = s.assess(single, sonnet).await;
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = 'c308b118 fixture' WHERE id = $1",
    )
    .bind(retracted)
    .bind(sonnet)
    .execute(pool)
    .await
    .expect("retract a BBA");
    let old = s.assessed("old", &[opus, sonnet]).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(old)
        .execute(pool)
        .await
        .expect("retire a claim");

    World {
        same_vendor: s.assessed("same vendor", &[opus, sonnet]).await,
        same_model: s.assessed("same model", &[opus, routed]).await,
        apart: s.assessed("apart", &[opus, gpt]).await,
        unknown: s.assessed("unknown", &[gpt, silent]).await,
        attested: s.assessed("attested", &[opus, differs]).await,
        one_agent: s.assessed("one agent", &[opus, opus]).await,
        siblings: s.assessed("siblings", &siblings).await,
        single,
    }
}

/// Every row of the tables the census reads.
async fn snapshot(pool: &PgPool) -> Vec<Option<String>> {
    let mut out = Vec::new();
    for table in [
        "mass_functions",
        "claims",
        "agents",
        "agent_prompt_snapshots",
    ] {
        let sql =
            format!("SELECT md5(string_agg(to_jsonb(t)::text, ',' ORDER BY t.id)) FROM {table} t");
        out.push(
            sqlx::query_scalar(&sql)
                .fetch_one(pool)
                .await
                .expect("snapshot"),
        );
    }
    out
}

async fn census(pool: &PgPool, opts: &Options) -> (Report, Vec<serde_json::Value>) {
    let (_scoped, viewer) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("a connection");
    let mut out = Vec::new();
    let report = run_read_only(&mut conn, &viewer, opts, &mut out)
        .await
        .expect("the census");
    let lines = std::str::from_utf8(&out)
        .expect("utf-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON line"))
        .collect();
    (report, lines)
}

fn near(got: f64, want: f64, what: &str) {
    assert!((got - want).abs() < 1e-9, "{what}: got {got}, want {want}");
}

/// The claim's Bel under each of [`VARIANTS`]; `None` when it has no line.
fn bels(lines: &[serde_json::Value], claim: Uuid) -> Option<Vec<f64>> {
    let line = lines
        .iter()
        .find(|l| l["claim_id"] == serde_json::json!(claim))?;
    let bel = |v: &serde_json::Value| v["bel"].as_f64().expect("a Bel");
    let candidates = line["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), VARIANTS.len());
    Some(candidates.iter().map(bel).collect())
}

fn assert_bels(lines: &[serde_json::Value], claim: Uuid, want: [f64; 4], what: &str) {
    let got = bels(lines, claim).unwrap_or_else(|| panic!("{what}: no line in {lines:#?}"));
    for (g, w) in got.into_iter().zip(want) {
        near(g, w, what);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn census_folds_each_claim_by_model_and_writes_nothing(pool: PgPool) {
    let w = seed(&pool).await;
    let before = snapshot(&pool).await;
    let (report, lines) = census(&pool, &Options::default()).await;
    assert_eq!(snapshot(&pool).await, before, "the census wrote nothing");
    assert!(report.transaction_read_only, "it ran READ ONLY");
    assert_eq!(report.transaction_isolation, "repeatable read");

    // VARIANTS order: vendor across agents, vendor every assessment, model
    // across agents, model every assessment.
    assert_bels(&lines, w.same_vendor, [ONE, ONE, TWO, TWO], "same vendor");
    assert_bels(&lines, w.same_model, [ONE; 4], "same model");
    assert_bels(&lines, w.unknown, [ONE; 4], "unknown model");
    assert_bels(&lines, w.attested, [ONE; 4], "attested over declared");
    assert_bels(&lines, w.one_agent, [TWO, ONE, TWO, ONE], "one agent");
    for (claim, what) in [
        (w.apart, "two vendors"),
        (w.siblings, "one human's agents"),
        (w.single, "one live assessment"),
    ] {
        assert_eq!(bels(&lines, claim), None, "{what}: no candidate changes it");
    }
    assert_eq!(lines.len(), 5, "{lines:#?}");

    let c = &report.counts;
    assert_eq!((c.claims, c.claim_frames, c.assessments), (8, 8, 15));
    assert_eq!(c.claim_frames_with_two_assessments, 7);
    assert_eq!(c.claim_frames_with_two_agents, 6, "one_agent has one");
    assert_eq!(c.claim_frames_with_two_owners, 5, "siblings share a human");
    let tally = |agents, assessments| Tally {
        agents,
        assessments,
    };
    assert_eq!(c.attested, tally(1, 1));
    assert_eq!(c.declared_differs_from_attested, tally(1, 1));
    assert_eq!(c.declared_only, tally(6, 13));
    assert_eq!(c.unknown_model, tally(1, 1));
    let opus = c.models.first().expect("a model");
    assert_eq!(opus.vendor_family, Some("claude"));
    assert_eq!(
        (opus.model.as_str(), opus.tally),
        ("claude-opus-4-6", tally(4, 10)),
        "opus 7, left, right, and the attested one"
    );

    let d = &report.dry_run;
    assert_eq!((d.candidates, d.scanned, d.folded), (7, 7, 7));
    assert_eq!((d.baseline_mismatches, d.unfoldable), (0, 0));
    let changed: Vec<u64> = d.variants.iter().map(|v| v.effect.claims_changed).collect();
    assert_eq!(changed, [4, 5, 3, 4]);
    let v = &d.variants[0].effect;
    assert_eq!((v.betp_lower, v.betp_higher), (4, 0));
    near(v.max_bel_drop, TWO - ONE, "the largest drop in Bel");
    near(v.betp_delta.max, (TWO - ONE) / 2.0, "the largest BetP move");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_model_counts_as_unknown_under_attested_only(pool: PgPool) {
    let w = seed(&pool).await;
    let opts = Options {
        model_source: ModelSource::AttestedOnly,
        ..Options::default()
    };
    let (report, lines) = census(&pool, &opts).await;
    assert_bels(&lines, w.apart, [ONE; 4], "two vendors, both only declared");
    assert_eq!(
        report.counts.models.len(),
        1,
        "one agent has a recorded start"
    );

    // A limit bounds the fold, never the counts.
    let limited = Options {
        limit: Some(2),
        ..Options::default()
    };
    let (report, _) = census(&pool, &limited).await;
    assert_eq!((report.dry_run.candidates, report.dry_run.scanned), (7, 2));
    assert_eq!(report.counts.claims, 8);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_with_a_bba_no_fold_accepts_is_counted_and_skipped(pool: PgPool) {
    let w = seed(&pool).await;
    sqlx::query(
        "UPDATE mass_functions SET masses = '{\"0\": \"most\"}'::jsonb WHERE claim_id = $1",
    )
    .bind(w.same_model)
    .execute(&pool)
    .await
    .expect("store a mass that is not a number");
    let (report, lines) = census(&pool, &Options::default()).await;
    assert_eq!((report.dry_run.unfoldable, report.dry_run.folded), (1, 6));
    assert_eq!(bels(&lines, w.same_model), None);
    assert_bels(&lines, w.unknown, [ONE; 4], "the other claims still fold");
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_cause_of_a_group_is_reported_apart(pool: PgPool) {
    let s = seeder(&pool).await;
    let opus = agent(&pool, "opus", Some("claude-opus-4-6")).await;
    let sonnet = agent(&pool, "sonnet", Some("claude-sonnet-4-6")).await;
    let gpt = agent(&pool, "gpt", Some("gpt-5")).await;
    let silent = agent(&pool, "silent", None).await;
    let unnamed = agent(&pool, "unnamed", Some("default")).await;
    let person = agent(&pool, "person", None).await;
    sqlx::query("UPDATE agents SET agent_type = 'human' WHERE id = $1")
        .bind(person)
        .execute(&pool)
        .await
        .expect("make the writer a human");
    let both = siblings(&pool, "both", ["claude-opus-4-6", "gpt-5"]).await;

    let shared = s.assessed("shared", &[opus, sonnet]).await;
    let by_person = s.assessed("by a person", &[opus, person]).await;
    let by_silent = s.assessed("by a silent agent", &[opus, silent]).await;
    let by_unnamed = s
        .assessed("by an unnamed model", &[opus, sonnet, unnamed])
        .await;
    let several = s.assessed("several unknown", &[silent, unnamed]).await;
    // Neither the opus nor the gpt agent shares a model with the other; the
    // human's two agents (worth one assessment, as served) join them.
    let bridged = s.assessed("bridged", &[opus, gpt, both[0], both[1]]).await;

    let (report, lines) = census(&pool, &Options::default()).await;
    assert_eq!(lines.len(), 6, "{lines:#?}");
    let three = 1.0 - 0.52_f64.powi(3);
    for (claim, cause, served, shared_only) in [
        (shared, "shared_model", TWO, ONE),
        (by_person, "one_human", TWO, TWO),
        (by_silent, "one_unknown_agent", TWO, TWO),
        (by_unnamed, "one_unknown_agent", three, TWO),
        (several, "several_unknown", TWO, TWO),
        (bridged, "human_on_several_families", three, three),
    ] {
        let line = lines
            .iter()
            .find(|l| l["claim_id"] == serde_json::json!(claim))
            .unwrap_or_else(|| panic!("{cause}: no line"));
        near(line["served"]["bel"].as_f64().unwrap(), served, cause);
        let vendor = &line["candidates"][0];
        assert_eq!(vendor["cause"], cause);
        near(vendor["bel"].as_f64().unwrap(), ONE, cause);
        near(
            vendor["shared_model_only"]["bel"].as_f64().unwrap(),
            shared_only,
            cause,
        );
    }

    let v = &report.dry_run.variants[0];
    assert_eq!((v.effect.claims_grouped, v.effect.claims_changed), (6, 6));
    let by_cause: Vec<_> = v
        .by_cause
        .iter()
        .map(|(cause, e)| (*cause, e.claims_changed))
        .collect();
    assert_eq!(
        by_cause,
        [
            (Cause::SharedModel, 1),
            (Cause::HumanOnSeveralFamilies, 1),
            (Cause::SeveralUnknown, 1),
            (Cause::OneUnknownAgent, 2),
            (Cause::OneHuman, 1),
        ]
    );
    let only = &v.shared_model_only;
    assert_eq!((only.claims_grouped, only.claims_changed), (2, 2));
    near(only.max_bel_drop, TWO - ONE, "shared model only");
    near(v.effect.max_bel_drop, three - ONE, "with every link");

    let names: Vec<&str> = report
        .counts
        .unrecognized_models
        .iter()
        .map(|m| m.model.as_str())
        .collect();
    assert_eq!(names, ["default"]);
    let unknown = report.counts.unknown_model;
    assert_eq!((unknown.agents, unknown.assessments), (3, 5));
    let of_a_human = report.counts.unknown_model_human;
    assert_eq!((of_a_human.agents, of_a_human.assessments), (1, 1));
}

/// The claim's cache may not fold a BBA that cites evidence its readers cannot
/// see, so the census must leave it out as the engine does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bba_that_may_not_enter_the_cache_is_left_out(pool: PgPool) {
    let s = seeder(&pool).await;
    let opus = agent(&pool, "opus", Some("claude-opus-4-6")).await;
    let sonnet = agent(&pool, "sonnet", Some("claude-sonnet-4-6")).await;
    let (member, group) = viewer_fixture::seed_agent_with_group(&pool, "c308b118 member").await;
    let claim = s.assessed("scoped", &[opus, sonnet]).await;
    let evidence = viewer_fixture::seed_evidence(&pool, claim, "document").await;
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'c308b118 fixture')",
    )
    .bind(evidence)
    .bind(member)
    .execute(&pool)
    .await
    .expect("pin the evidence");
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(evidence)
        .bind(group)
        .execute(&pool)
        .await
        .expect("narrow the evidence to a group");
    let hidden = s.assess(claim, member).await;
    sqlx::query("UPDATE mass_functions SET evidence_id = $2 WHERE id = $1")
        .bind(hidden)
        .bind(evidence)
        .execute(&pool)
        .await
        .expect("cite the evidence");

    let (report, lines) = census(&pool, &Options::default()).await;
    let d = &report.dry_run;
    assert_eq!((d.folded, d.baseline_mismatches), (1, 0));
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["bbas"], 2, "the third BBA is out of scope");
    near(lines[0]["served"]["bel"].as_f64().unwrap(), TWO, "served");
}

/// One claim by two agents of one human, in a database where that human is
/// found by the census's own reads and no longer by the engine's: the counts
/// ask for the two agents' humans, then the census's fold does, then the
/// engine's. So the two served folds differ.
async fn seed_a_baseline_mismatch(pool: &PgPool) -> Uuid {
    let s = seeder(pool).await;
    let pair = siblings(pool, "mismatch", ["claude-opus-4-6"; 2]).await;
    let claim = s.assessed("mismatch", &pair).await;
    sqlx::raw_sql(
        "ALTER FUNCTION public.epigraph_human_of(uuid, boolean) RENAME TO real_human_of; \
         CREATE FUNCTION public.epigraph_human_of(a uuid, live boolean) RETURNS uuid \
         LANGUAGE plpgsql VOLATILE AS $$ \
         DECLARE n int := coalesce(nullif(current_setting('c308b118.calls', true), ''), '0')::int; \
         BEGIN \
             PERFORM set_config('c308b118.calls', (n + 1)::text, true); \
             RETURN CASE WHEN n < 4 THEN public.real_human_of(a, live) END; \
         END $$;",
    )
    .execute(pool)
    .await
    .expect("make the human lookup forget");
    claim
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_the_engine_folds_differently_is_a_mismatch(pool: PgPool) {
    let claim = seed_a_baseline_mismatch(&pool).await;
    let (report, lines) = census(&pool, &Options::default()).await;
    let d = &report.dry_run;
    assert_eq!((d.folded, d.baseline_mismatches), (1, 1));
    assert_eq!(bels(&lines, claim), None, "its deltas are void");
    assert!(d.variants.iter().all(|v| v.effect.claims_grouped == 0));

    let url = viewer_fixture::database_url_for(&pool).await;
    let dir = std::env::temp_dir().join(format!("model_dependence_census_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let ran = run_bin(&dir, &url, Some(&url), &dir.join("findings.jsonl"));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ran.status.code(), Some(1), "a mismatch voids the run");
    let report: serde_json::Value = serde_json::from_slice(&ran.stdout).expect("summary JSON");
    assert_eq!(report["dry_run"]["baseline_mismatches"], 1);
    let log = String::from_utf8_lossy(&ran.stderr);
    assert!(
        log.contains(&claim.to_string()),
        "the claim is named: {log}"
    );
}

fn run_bin(dir: &Path, url: &str, maintenance: Option<&str>, out: &Path) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", url)
        .env("RUST_LOG", "warn")
        .args(["--out", out.to_str().expect("utf-8 path")])
        .current_dir(dir);
    if let Some(m) = maintenance {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    cmd.output().expect("run the binary")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_binary_writes_jsonl_and_refuses_without_a_maintenance_dsn(pool: PgPool) {
    let w = seed(&pool).await;
    let url = viewer_fixture::database_url_for(&pool).await;
    let dir = std::env::temp_dir().join(format!("model_dependence_census_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("findings.jsonl");

    let refused = run_bin(&dir, &url, None, &out);
    assert!(!refused.status.success(), "no maintenance DSN is refused");
    assert!(!out.exists(), "refused before the file is created");

    let before = snapshot(&pool).await;
    let ran = run_bin(&dir, &url, Some(&url), &out);
    assert!(
        ran.status.success(),
        "census exited {:?}: {}",
        ran.status.code(),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(snapshot(&pool).await, before, "the binary wrote nothing");
    let report: serde_json::Value = serde_json::from_slice(&ran.stdout).expect("summary JSON");
    assert_eq!(report["transaction_read_only"], true);
    assert_eq!(report["statement_timeout"], "5min", "limited by default");
    assert_eq!(report["dry_run"]["variants"][0]["claims_changed"], 4);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&out)
            .expect("stat the findings")
            .permissions(),
    );
    assert_eq!(mode & 0o077, 0, "owner-only, got {mode:o}");
    let text = std::fs::read_to_string(&out).expect("the findings");
    assert_eq!(text.lines().count(), 5);
    assert!(text.contains(&w.same_model.to_string()));

    let again = run_bin(&dir, &url, Some(&url), &out);
    assert!(!again.status.success(), "an existing --out is refused");
    assert_eq!(
        std::fs::read_to_string(&out).expect("the findings"),
        text,
        "and left as it was"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
