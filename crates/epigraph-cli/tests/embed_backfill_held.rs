//! The embedding backfills hold a claim that is due to be sealed: its text goes
//! to no provider unless the operator names the claim, it is reported, and it
//! does not use up `--limit`.
//!
//! Each binary run uses `env_clear()` and a temp-dir cwd, as
//! `embed_backfill_workflows.rs` does.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use epigraph_cli::embed_backfill::backfill_claims;
use epigraph_cli::reembed::{run, texts_to_send, ReembedConfig, ReembedSummary, ReembedTarget};
use epigraph_db::repos::privatization::{
    PrivatizationRepository, PLAN_TTL_HOURS, RESEAL_OPEN_ACTION,
};
use epigraph_db::ClaimRepository;
use epigraph_embeddings::{EmbeddingError, EmbeddingService, TokenUsage};
use sqlx::PgPool;
use uuid::Uuid;

/// `bin` with `args` on `pool`'s database: exit status, stdout, stderr.
async fn run_bin(bin: &str, pool: &PgPool, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(bin)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", fixture::database_url_for(pool).await)
        .env("RUST_LOG", "warn")
        .env("EPIGRAPH_ENV", "test")
        .current_dir(std::env::temp_dir())
        .args(args)
        .output()
        .expect("run the binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn has(pool: &PgPool, table: &str, column: &str, id: Uuid) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT {column} IS NOT NULL FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the vector column")
}

/// Mark `claim` as sealed.
async fn seal(pool: &PgPool, group: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("a key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seal the claim");
}

/// One claim in an applied seal plan, one opened for a re-seal, one sealed and
/// one free, made in that order.
struct World {
    agent: Uuid,
    group: Uuid,
    planned: Uuid,
    opened: Uuid,
    sealed: Uuid,
    free: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (agent, group) = fixture::seed_agent_with_group(pool, "backfill-held").await;
    let mut claims = Vec::new();
    for (age, text) in [(4, "planned"), (3, "opened"), (2, "sealed"), (1, "free")] {
        let claim = fixture::seed_group_claim(pool, agent, group, text).await;
        sqlx::query(
            "UPDATE claims SET created_at = now() - make_interval(hours => $2) WHERE id = $1",
        )
        .bind(claim)
        .bind(age)
        .execute(pool)
        .await
        .expect("age the claim");
        claims.push(claim);
    }
    let [planned, opened, sealed, free] = claims[..] else {
        unreachable!("four claims")
    };
    fixture::seed_seal_plan(pool, agent, group, &[planned], 0).await;
    let old = fixture::seed_seal_plan(pool, agent, group, &[opened], 100).await;
    fixture::seed_plan_act(pool, old, agent, opened, RESEAL_OPEN_ACTION).await;
    seal(pool, group, sealed).await;
    World {
        agent,
        group,
        planned,
        opened,
        sealed,
        free,
    }
}

/// The two oldest claims are held, and `--limit 1` still reaches the free one.
/// Both are reported, with the time the hold ends, by a dry run too. Naming one
/// sends it, before any other; naming a sealed claim does not.
///
/// Mutation: the hold dropped from the selection -> the limit goes to a held
/// claim, which is then sent or skipped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_claim_is_reported_and_leaves_the_limit_to_others(pool: PgPool) {
    const BIN: &str = env!("CARGO_BIN_EXE_embed_backfill");
    let w = world(&pool).await;
    let embedded = |claim| has(&pool, "claims", "embedding", claim);
    let reports = |stdout: &str, stderr: &str, held: &[Uuid]| {
        let count = format!("embed_backfill: {} claims held", held.len());
        assert!(stdout.contains(&count), "{stdout}\n{stderr}");
        for claim in [w.planned, w.opened, w.sealed, w.free] {
            assert_eq!(
                stderr.contains(&format!("{claim}: held ")),
                held.contains(&claim),
                "{claim}\n{stderr}"
            );
        }
    };

    let (code, stdout, stderr) = run_bin(BIN, &pool, &["--limit", "1", "--dry-run"]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("embed_backfill: 1 claims need"), "{stdout}");
    reports(&stdout, &stderr, &[w.planned, w.opened]);
    assert!(stderr.contains(&format!("{}: held until 2", w.planned)));
    assert!(stderr.contains(&format!("{}: held with no end date", w.opened)));

    let mock = ["--limit", "1", "--allow-mock"];
    let (code, stdout, stderr) = run_bin(BIN, &pool, &mock).await;
    assert_eq!(code, Some(0), "a held claim is not a failure: {stderr}");
    reports(&stdout, &stderr, &[w.planned, w.opened]);
    assert!(embedded(w.free).await, "{stdout}\n{stderr}");
    assert!(!embedded(w.planned).await && !embedded(w.opened).await);

    // A later claim that is free, so that the named one must come first.
    fixture::seed_group_claim(&pool, w.agent, w.group, "another").await;
    sqlx::query("UPDATE claims SET created_at = now() + interval '1 hour' WHERE id = $1")
        .bind(w.opened)
        .execute(&pool)
        .await
        .expect("make the named claim the newest");
    let (opened, sealed) = (w.opened.to_string(), w.sealed.to_string());
    let args = [
        "--limit",
        "1",
        "--allow-mock",
        "--send-held",
        &sealed,
        &opened,
    ];
    let (code, stdout, stderr) = run_bin(BIN, &pool, &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    reports(&stdout, &stderr, &[w.planned]);
    assert!(
        embedded(w.opened).await,
        "the named claim is sent: {stdout}\n{stderr}"
    );
    assert!(!embedded(w.sealed).await, "a sealed claim is not");

    let args = ["--space", "any", "--send-held", &opened];
    assert_eq!(
        run_bin(BIN, &pool, &args).await.0,
        Some(2),
        "nothing is held there"
    );
}

/// What holds a claim, and until when. The report, the check before a send and
/// the drain's own check ([`PrivatizationRepository::seal_holds_text_conn`])
/// agree on every case.
#[sqlx::test(migrations = "../../migrations")]
async fn each_check_holds_the_same_claims(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "backfill-holds").await;
    let (other_agent, other) = fixture::seed_agent_with_group(&pool, "backfill-other").await;
    let mut cases: BTreeMap<Uuid, (&str, Option<Option<i64>>)> = BTreeMap::new();
    let ttl = PLAN_TTL_HOURS;
    let seconds = |hours: i64| Some(Some(hours * 3600));
    let claim = |text: &'static str| fixture::seed_group_claim(&pool, agent, group, text);

    let c = claim("no plan").await;
    cases.insert(c, ("no plan", None));
    let c = claim("a new plan").await;
    fixture::seed_seal_plan(&pool, agent, group, &[c], 0).await;
    cases.insert(c, ("a new plan", seconds(ttl)));
    let c = claim("two plans").await;
    fixture::seed_seal_plan(&pool, agent, group, &[c], 3).await;
    fixture::seed_seal_plan(&pool, agent, group, &[c], 1).await;
    cases.insert(c, ("two plans: the later one's end", seconds(ttl - 1)));
    let c = claim("an expired plan").await;
    fixture::seed_seal_plan(&pool, agent, group, &[c], 5).await;
    cases.insert(c, ("an expired plan", None));
    let c = claim("another group's plan").await;
    fixture::seed_seal_plan(&pool, other_agent, other, &[c], 0).await;
    cases.insert(c, ("another group's plan", None));
    for (state, mode, held) in [
        ("applied_with_drift", "seal", true),
        ("previewed", "seal", false),
        ("reverted", "seal", false),
        ("applied", "restrict", false),
    ] {
        let c = claim("a plan's state").await;
        let plan = fixture::seed_seal_plan(&pool, agent, group, &[c], 0).await;
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("past the plan guards");
        sqlx::query("UPDATE privatization_plans SET state = $2, mode = $3 WHERE id = $1")
            .bind(plan)
            .bind(state)
            .bind(mode)
            .execute(&mut *tx)
            .await
            .expect("set the plan's state");
        tx.commit().await.expect("commit");
        cases.insert(c, (state, if held { seconds(ttl) } else { None }));
    }
    let c = claim("unsealed for good").await;
    let plan = fixture::seed_seal_plan(&pool, agent, group, &[c], 0).await;
    fixture::seed_plan_act(&pool, plan, agent, c, "item.seal").await;
    fixture::seed_plan_act(&pool, plan, agent, c, "item.unseal").await;
    cases.insert(c, ("unsealed for good", None));
    let c = claim("opened for a re-seal").await;
    let plan = fixture::seed_seal_plan(&pool, agent, group, &[c], 100).await;
    fixture::seed_plan_act(&pool, plan, agent, c, RESEAL_OPEN_ACTION).await;
    cases.insert(c, ("opened for a re-seal", Some(None)));

    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let listed: BTreeMap<Uuid, Option<DateTime<Utc>>> =
        ClaimRepository::claims_held_for_sealing(&pool, &viewer)
            .await
            .expect("the held claims")
            .into_iter()
            .collect();
    let selected: Vec<Uuid> =
        ClaimRepository::find_claims_needing_embeddings(&pool, &viewer, &[], 100)
            .await
            .expect("select")
            .into_iter()
            .map(|(id, _)| id)
            .collect();
    let mut conn = pool.acquire().await.expect("acquire");
    for (claim, (what, until)) in &cases {
        let held = until.is_some();
        assert_eq!(listed.contains_key(claim), held, "listed: {what}");
        assert_eq!(selected.contains(claim), !held, "selected: {what}");
        assert_eq!(
            PrivatizationRepository::seal_holds_text_conn(&mut conn, *claim)
                .await
                .expect("the drain's check"),
            held,
            "the drain: {what}"
        );
        match (until, listed.get(claim)) {
            (Some(Some(seconds)), Some(Some(at))) => {
                let off = *at - (Utc::now() + Duration::seconds(*seconds));
                assert!(off.num_seconds().abs() < 300, "{what}: ends at {at}");
            }
            (Some(None), end) => assert_eq!(end, Some(&None), "{what}"),
            (None, _) => {}
            (Some(Some(_)), end) => panic!("{what}: {end:?}"),
        }
    }
}

/// Records what it is sent, and on its first request puts `claim` into a seal
/// plan.
struct Recording {
    dim: usize,
    sent: Mutex<Vec<String>>,
    plans: Mutex<Option<(PgPool, Uuid, Uuid, Uuid)>>,
}

impl Recording {
    fn new(dim: usize) -> Self {
        Self {
            dim,
            sent: Mutex::default(),
            plans: Mutex::default(),
        }
    }

    fn sent(&self) -> Vec<String> {
        let mut sent = self.sent.lock().expect("sent").clone();
        sent.sort();
        sent
    }
}

#[async_trait]
impl EmbeddingService for Recording {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.sent.lock().expect("sent").push(text.to_string());
        let plan = self.plans.lock().expect("plans").take();
        if let Some((pool, agent, group, claim)) = plan {
            fixture::seed_seal_plan(&pool, agent, group, &[claim], 0).await;
        }
        Ok(vec![0.01; self.dim])
    }

    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        let mut out = Vec::new();
        for text in texts {
            out.push(self.generate(text).await?);
        }
        Ok(out)
    }

    fn dimension(&self) -> usize {
        self.dim
    }

    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }

    fn reset_token_usage(&self) {}

    async fn health_check(&self) -> Result<(), EmbeddingError> {
        Ok(())
    }
}

/// A claim planned for a seal after the selection is not sent when its turn
/// comes, and is not a failure; named, it is sent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_held_after_the_selection_is_not_sent(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "backfill-turn").await;
    fixture::seed_group_claim(&pool, agent, group, "first").await;
    let second = fixture::seed_group_claim(&pool, agent, group, "second").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let rows = ClaimRepository::find_claims_needing_embeddings(&pool, &viewer, &[], 100)
        .await
        .expect("select");
    assert_eq!(rows.len(), 2, "CALIBRATION: both are owed a vector");

    let provider = Recording::new(1536);
    *provider.plans.lock().expect("plans") = Some((pool.clone(), agent, group, second));
    let done = backfill_claims(&pool, &viewer, &provider, rows.clone(), &[]).await;
    assert_eq!(done, (1, 0));
    assert_eq!(provider.sent(), ["first"]);
    let done = backfill_claims(&pool, &viewer, &provider, rows, &[second]).await;
    assert_eq!(done, (1, 0));
    assert_eq!(provider.sent(), ["first", "second"]);
}

async fn reembed(
    pool: &PgPool,
    target: ReembedTarget,
    send_held: Vec<Uuid>,
) -> (Vec<String>, ReembedSummary) {
    let provider = Arc::new(Recording::new(3072));
    let summary = run(
        pool,
        ReembedConfig {
            target,
            batch_size: 1,
            embedding_provider: provider.clone(),
            checkpoint_path: None,
            send_held,
        },
    )
    .await
    .expect("reembed");
    (provider.sent(), summary)
}

/// `reembed` holds the same claims, and the evidence of each; an evidence row is
/// named by its claim.
#[sqlx::test(migrations = "../../migrations")]
async fn reembed_holds_a_claim_and_its_evidence(pool: PgPool) {
    let w = world(&pool).await;
    for (claim, text) in [
        (w.planned, "planned figure"),
        (w.planned, "planned table"),
        (w.opened, "opened figure"),
        (w.free, "free figure"),
    ] {
        sqlx::query(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
             VALUES ($1, 'figure', sha256($2::bytea), $2)",
        )
        .bind(claim)
        .bind(text)
        .execute(&pool)
        .await
        .expect("seed evidence");
    }
    let held = |s: &ReembedSummary| s.held.iter().map(|(c, _)| *c).collect::<Vec<_>>();

    for (target, free, opened) in [
        (ReembedTarget::Claims, "free", "opened"),
        (ReembedTarget::Evidence, "free figure", "opened figure"),
    ] {
        let (sent, summary) = reembed(&pool, target, Vec::new()).await;
        assert_eq!(sent, [free], "{target:?}");
        assert_eq!(held(&summary), [w.opened, w.planned], "{target:?}");
        assert!(summary.held[0].1.is_none() && summary.held[1].1.is_some());

        let (sent, summary) = reembed(&pool, target, vec![w.opened, w.sealed]).await;
        assert_eq!(sent, [opened], "{target:?}");
        assert_eq!(held(&summary), [w.planned], "{target:?}");
    }

    let planned = w.planned.to_string();
    let bin = env!("CARGO_BIN_EXE_reembed");
    let args = ["--target", "claims", "--allow-mock"];
    let (code, stdout, stderr) = run_bin(bin, &pool, &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("reembed: 1 claims held"), "{stdout}");
    assert!(
        stderr.contains(&format!("{planned}: held until 2")),
        "{stderr}"
    );
    let args = [
        "--target",
        "claims",
        "--allow-mock",
        "--send-held",
        &planned,
    ];
    let (code, stdout, stderr) = run_bin(bin, &pool, &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains("held"), "{stdout}");
    assert!(has(&pool, "claims", "embedding_3072", w.planned).await);
}

/// An evidence row left open under a sealed claim is held as well: counted, its
/// text neither sent nor printed, whatever is named. So is one whose claim is
/// sealed, or comes to be planned for a seal, after its batch was selected.
///
/// Mutation: the rule dropped from the last read -> the late seals are missed.
/// Dropped from the selection alone, nothing more is sent: the last read asks
/// it of every row again.
#[sqlx::test(migrations = "../../migrations")]
async fn reembed_holds_the_evidence_of_a_sealed_claim(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "reembed-sealed").await;
    let mut claims = Vec::new();
    let mut rows = Vec::new();
    for text in ["sealed", "late", "planned", "free"] {
        let claim = fixture::seed_group_claim(&pool, agent, group, text).await;
        let row: Uuid = sqlx::query_scalar(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
             VALUES ($1, 'document', sha256($2::bytea), $2) RETURNING id",
        )
        .bind(claim)
        .bind(format!("{text} quokka"))
        .fetch_one(&pool)
        .await
        .expect("seed evidence");
        claims.push(claim);
        rows.push(row);
    }
    seal(&pool, group, claims[0]).await;

    let config = ReembedConfig {
        target: ReembedTarget::Evidence,
        batch_size: 10,
        embedding_provider: Arc::new(Recording::new(3072)),
        checkpoint_path: None,
        send_held: vec![claims[0], claims[1]],
    };
    let texts = || async {
        let read = texts_to_send(&pool, &config, &rows).await.expect("texts");
        let mut texts: Vec<String> = read.into_iter().map(|(_, text)| text).collect();
        texts.sort();
        texts
    };
    assert_eq!(
        texts().await,
        ["free quokka", "late quokka", "planned quokka"]
    );
    seal(&pool, group, claims[1]).await;
    fixture::seed_seal_plan(&pool, agent, group, &[claims[2]], 0).await;
    assert_eq!(texts().await, ["free quokka"], "asked again before sending");

    let args = ["--target", "evidence", "--allow-mock", "--send-held"];
    let named = [claims[0].to_string(), claims[1].to_string()];
    let args: Vec<&str> = args.into_iter().chain(named.iter().map(|c| &**c)).collect();
    let (code, stdout, stderr) = run_bin(env!("CARGO_BIN_EXE_reembed"), &pool, &args).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("reembed: 3 rows held: text not sent (2 of them under a sealed claim)"),
        "{stdout}"
    );
    assert!(stdout.contains("reembed: 1 claims held"), "{stdout}");
    assert!(!format!("{stdout}{stderr}").contains("quokka"));
    for (row, sent) in rows.iter().zip([false, false, false, true]) {
        assert_eq!(has(&pool, "evidence", "embedding_3072", *row).await, sent);
    }

    let (sent, summary) = reembed(&pool, ReembedTarget::Evidence, claims.clone()).await;
    assert_eq!(sent, ["planned quokka"], "only the claim not sealed yet");
    assert_eq!((summary.held_rows, summary.held_under_sealed_claim), (2, 2));
    assert!(summary.held.is_empty());
}
