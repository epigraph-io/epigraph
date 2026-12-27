//! `embed_backfill --space`: claims embedded into a LOCAL space with no call
//! off this host, and no fallback to another provider (backlog a05fa2ba).
//!
//! These drive the real binary. Every run has a usable-looking
//! `OPENAI_API_KEY`, and every proxy variable names a decoy listener that
//! counts connections: a client that honours a proxy, or one that reaches for
//! an external API, connects to it. The local model is a `wiremock` server
//! speaking Text-Embeddings-Inference's `/info` and `/embed` on 127.0.0.1.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use epigraph_cli::embed_backfill::{backfill_space, connect_local_space};
use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, EmbeddingSpaceRepository};
use epigraph_embeddings::{EmbeddingError, EmbeddingService, LoopbackSettings, TokenUsage};
use sqlx::PgPool;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const SPACE: &str = "local-test-4";
const MODEL: &str = "example/model";
/// SHA-256 of `abc`, the weights file's content.
const WEIGHTS_HASH: &str =
    "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// Counts the connections made to it, and answers none.
fn decoy_proxy() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind decoy");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    std::thread::spawn(move || {
        for _connection in listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    (url, hits)
}

struct World {
    pool: PgPool,
    server: MockServer,
    weights: PathBuf,
    proxy: String,
    proxied: Arc<AtomicUsize>,
    space: Uuid,
}

impl World {
    /// A registered local space and a server for it that serves `served_model`.
    async fn new(pool: &PgPool, served_model: &str) -> Self {
        let space = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
             VALUES ($1, $2, 'local', $3, 4, $4)",
        )
        .bind(space)
        .bind(SPACE)
        .bind(MODEL)
        .bind(WEIGHTS_HASH)
        .execute(pool)
        .await
        .expect("register the local space");

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "model_id": served_model, "max_client_batch_size": 8,
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/embed"))
            .respond_with(|r: &Request| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
                let n = body["inputs"].as_array().expect("inputs").len();
                ResponseTemplate::new(200).set_body_json(vec![[3.0, 4.0, 0.0, 0.0]; n])
            })
            .mount(&server)
            .await;

        let weights = std::env::temp_dir().join(format!("{space}.weights"));
        std::fs::write(&weights, b"abc").expect("write weights");
        let (proxy, proxied) = decoy_proxy();
        Self {
            pool: pool.clone(),
            server,
            weights,
            proxy,
            proxied,
            space,
        }
    }

    async fn run(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_embed_backfill"));
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env(
                "DATABASE_URL",
                viewer_fixture::database_url_for(&self.pool).await,
            )
            .env("RUST_LOG", "info")
            .env("OPENAI_API_KEY", "test-key-never-used")
            .env("EPIGRAPH_LOCAL_EMBEDDING_URL", self.server.uri())
            .env("EPIGRAPH_LOCAL_EMBEDDING_WEIGHTS", &self.weights)
            // From a worktree, `dotenvy` would load the repository's `.env`.
            .current_dir(std::env::temp_dir())
            .args(args);
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            cmd.env(name, &self.proxy)
                .env(name.to_lowercase(), &self.proxy);
        }
        tokio::task::spawn_blocking(move || cmd.output())
            .await
            .expect("join")
            .expect("run embed_backfill")
    }

    /// (claim, vector) of every row of the store.
    async fn stored(&self) -> Vec<(Uuid, Uuid, String)> {
        sqlx::query_as(
            "SELECT claim_id, space_id, vector::text FROM claim_embeddings ORDER BY claim_id",
        )
        .fetch_all(&self.pool)
        .await
        .expect("read claim_embeddings")
    }

    /// The run failed, wrote no vector anywhere, and tried no other provider.
    async fn assert_refused(&self, out: &Output, why: &str) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(why), "expected {why:?} in: {stderr}");
        assert_eq!(self.stored().await, []);
        assert_eq!(self.openai_vectors().await, 0);
        assert_eq!(self.proxied.load(Ordering::SeqCst), 0, "no other provider");
    }

    /// Every text the server was sent, in order.
    async fn sent(&self) -> Vec<String> {
        let requests = self.server.received_requests().await.expect("on");
        requests
            .iter()
            .filter(|r| r.url.path() == "/embed")
            .flat_map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
                serde_json::from_value::<Vec<String>>(body["inputs"].clone()).expect("inputs")
            })
            .collect()
    }

    /// Refuse, with 413, each `/embed` request whose text starts with `prefix`.
    async fn refuse_texts(&self, prefix: &'static str) {
        Mock::given(method("POST"))
            .and(path("/embed"))
            .and(move |r: &Request| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
                body["inputs"][0]
                    .as_str()
                    .is_some_and(|t| t.starts_with(prefix))
            })
            .respond_with(ResponseTemplate::new(413))
            .with_priority(1)
            .mount(&self.server)
            .await;
    }

    async fn openai_vectors(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM claims \
              WHERE embedding IS NOT NULL OR embedding_3072 IS NOT NULL",
        )
        .fetch_one(&self.pool)
        .await
        .expect("count column vectors")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.weights);
    }
}

/// Seals `claim` as the seal does for what this file reads: its ciphertext row.
/// The content is left in place, so a run that reads it is seen.
async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) \
         VALUES ($1, 0, 'active')",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seal");
}

async fn retire(pool: &PgPool, claim: Uuid) {
    let retired = ClaimRepository::deprecate_claim(pool, ClaimId::from_uuid(claim)).await;
    assert_eq!(retired.expect("retire"), 1);
}

async fn set(pool: &PgPool, claim: Uuid, assignment: &str) {
    let done = sqlx::query(&format!("UPDATE claims SET {assignment} WHERE id = $1"))
        .bind(claim)
        .execute(pool)
        .await
        .expect("update claim");
    assert_eq!(done.rows_affected(), 1);
}

async fn executes(pool: &PgPool, workflow: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES (gen_random_uuid(), $1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(workflow)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed executes edge");
}

async fn seed_claim(pool: &PgPool) -> Uuid {
    let (agent, group) = viewer_fixture::seed_agent_with_group(pool, "local-space").await;
    viewer_fixture::seed_group_claim(pool, agent, group, "text that stays on this host").await
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_is_embedded_into_the_local_space_with_no_external_call(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let claim = seed_claim(&pool).await;

    let out = world.run(&["--space", SPACE]).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert_eq!(
        world.stored().await,
        [(claim, world.space, "[0.6,0.8,0,0]".to_string())],
        "the served vector, unit length, in the local space only"
    );
    assert_eq!(world.openai_vectors().await, 0, "no column vector");
    assert_eq!(
        world.proxied.load(Ordering::SeqCst),
        0,
        "nothing tried to leave this host"
    );

    // The boot line names the provider and the space (tracing colours fields).
    let log = format!("{stdout}{stderr}");
    let boot: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("Embedding service: local model over loopback"))
        .collect();
    assert_eq!(boot.len(), 1, "{log}");
    assert!(
        boot[0].contains("local") && boot[0].contains(SPACE) && boot[0].contains(MODEL),
        "{}",
        boot[0]
    );

    // A second run has nothing left to do: only its connect probe is embedded.
    let embeds = || async {
        let requests = world.server.received_requests().await.expect("on");
        requests.iter().filter(|r| r.url.path() == "/embed").count()
    };
    let before = embeds().await;
    let again = world.run(&["--space", SPACE]).await;
    assert!(again.status.success());
    assert_eq!(embeds().await, before + 1);
    assert_eq!(world.stored().await.len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_local_model_that_does_not_match_the_space_writes_nothing_and_does_not_fall_back(
    pool: PgPool,
) {
    let world = World::new(&pool, "example/other").await;
    seed_claim(&pool).await;
    let out = world.run(&["--space", SPACE]).await;
    world.assert_refused(&out, "example/other").await;

    std::fs::write(&world.weights, b"abd").expect("other weights");
    let out = world.run(&["--space", SPACE]).await;
    world.assert_refused(&out, "hashes to").await;

    // Nothing listens on the discard port.
    let out = world
        .run(&[
            "--space",
            SPACE,
            "--local-embedding-url",
            "http://127.0.0.1:9",
        ])
        .await;
    world
        .assert_refused(&out, "local embedding provider for space")
        .await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_an_external_and_a_retired_space_are_refused(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    seed_claim(&pool).await;
    let out = world.run(&["--space", "no-such-space"]).await;
    world.assert_refused(&out, "no embedding space named").await;
    let out = world.run(&["--space", "openai-3-small-1536"]).await;
    world.assert_refused(&out, "not to a local model").await;

    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
        .bind(world.space)
        .execute(&pool)
        .await
        .expect("retire the space");
    let out = world.run(&["--space", SPACE]).await;
    world.assert_refused(&out, "is retired").await;
}

/// A live local space that serves the right model and weights, but holds
/// evidence vectors, takes no claim: neither a dry run (which would count every
/// claim as missing) nor a real one, and the provider refuses it on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_space_that_holds_evidence_is_refused(pool: PgPool) {
    const EVIDENCE_SPACE: &str = "local-evidence-4";
    const WHY: &str = "local-evidence-4 holds evidence, not claims";
    let world = World::new(&pool, MODEL).await;
    seed_claim(&pool).await;
    sqlx::query(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash, holds) \
         VALUES (gen_random_uuid(), $1, 'local', $2, 4, $3, 'evidence')",
    )
    .bind(EVIDENCE_SPACE)
    .bind(MODEL)
    .bind(WEIGHTS_HASH)
    .execute(&pool)
    .await
    .expect("register the evidence space");

    let dry = world.run(&["--space", EVIDENCE_SPACE, "--dry-run"]).await;
    world.assert_refused(&dry, WHY).await;
    let real = world.run(&["--space", EVIDENCE_SPACE]).await;
    world.assert_refused(&real, WHY).await;

    let space = EmbeddingSpaceRepository::by_name(&pool, EVIDENCE_SPACE)
        .await
        .expect("read the space")
        .expect("registered");
    let settings = LoopbackSettings {
        base_url: world.server.uri(),
        weights_path: world.weights.clone(),
    };
    let refused = connect_local_space(&space, &settings)
        .await
        .expect_err("refused")
        .to_string();
    assert!(refused.contains(WHY), "{refused}");
    assert_eq!(world.sent().await, Vec::<String>::new());
}

/// The text of a claim outside the embeddable population when the run starts
/// is not sent, not even to the local server. One claim per clause of the selection.
#[sqlx::test(migrations = "../../migrations")]
async fn text_outside_the_embeddable_population_is_not_sent(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-population").await;
    let seed = |text: &'static str| viewer_fixture::seed_group_claim(&pool, agent, group, text);

    let owed = seed("owed").await;
    retire(&pool, seed("retired").await).await;
    seal(&pool, seed("sealed").await, group).await;
    set(
        &pool,
        seed("telemetry").await,
        "labels = ARRAY['telemetry']",
    )
    .await;
    set(
        &pool,
        seed("event").await,
        "properties = '{\"event\": \"x\"}'::jsonb",
    )
    .await;

    // A step of an opted-out plan, and the step's evolved head, which shares
    // its lineage and is executed by nothing.
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, embed_opt_out) \
         VALUES ($1, 'local-population', 0, 'goal', '{}'::jsonb, true)",
    )
    .bind(workflow)
    .execute(&pool)
    .await
    .expect("seed workflow");
    let step = seed("opted out step").await;
    executes(&pool, workflow, step).await;
    let lineage = format!("step_lineage_id = '{}'", Uuid::new_v4());
    set(&pool, step, &lineage).await;
    set(&pool, seed("opted out head").await, &lineage).await;
    // A plan claim with no lineage: only its own edge excludes it.
    executes(&pool, workflow, seed("opted out thesis").await).await;

    let out = world.run(&["--space", SPACE]).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");

    let sent = world.sent().await;
    // The connect probe, then the one claim that is owed a vector.
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1], "owed", "{sent:?}");
    let stored: Vec<Uuid> = world.stored().await.into_iter().map(|r| r.0).collect();
    assert_eq!(stored, [owed]);
}

/// What happens to a claim while the run is at the provider.
#[derive(Clone, Copy)]
enum Change {
    Seal,
    Retire,
    Telemetry,
    OptOut,
    /// Rewrites the text; the claim stays in the population.
    Edit,
    /// Retires the space; the id is the space's.
    RetireSpace,
}

/// A provider that records every text it is sent and, before it answers for
/// a text, makes the `changes` listed under it. A text starting with `slow`
/// gets no answer.
struct ChangesClaims {
    pool: PgPool,
    group: Uuid,
    changes: Vec<(&'static str, Change, Uuid)>,
    sent: std::sync::Mutex<Vec<String>>,
    /// The probe gets no answer either.
    hung: bool,
}

impl ChangesClaims {
    fn new(pool: &PgPool, group: Uuid, changes: Vec<(&'static str, Change, Uuid)>) -> Self {
        Self {
            pool: pool.clone(),
            group,
            changes,
            sent: std::sync::Mutex::default(),
            hung: false,
        }
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().expect("sent").clone()
    }
}

#[async_trait::async_trait]
impl EmbeddingService for ChangesClaims {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.sent.lock().expect("sent").push(text.to_string());
        for (_, change, claim) in self.changes.iter().filter(|(during, ..)| *during == text) {
            match change {
                Change::Seal => seal(&self.pool, *claim, self.group).await,
                Change::Retire => retire(&self.pool, *claim).await,
                Change::Telemetry => {
                    set(&self.pool, *claim, "labels = ARRAY['telemetry']").await;
                }
                Change::OptOut => opt_out(&self.pool, *claim).await,
                Change::Edit => set(&self.pool, *claim, "content = 'edited'").await,
                Change::RetireSpace => {
                    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
                        .bind(claim)
                        .execute(&self.pool)
                        .await
                        .expect("retire the space");
                }
            }
        }
        if text.starts_with("slow") {
            return Err(EmbeddingError::NetworkError("timed out".to_string()));
        }
        Ok(vec![0.6, 0.8, 0.0, 0.0])
    }

    async fn batch_generate(&self, _texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        unreachable!("the backfill sends one text at a time")
    }

    fn dimension(&self) -> usize {
        4
    }

    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }

    fn reset_token_usage(&self) {}

    async fn health_check(&self) -> Result<(), EmbeddingError> {
        if self.hung {
            return Err(EmbeddingError::NetworkError("timed out".to_string()));
        }
        Ok(())
    }
}

/// Makes `claim` a plan claim of a workflow that opted out of embedding.
async fn opt_out(pool: &PgPool, claim: Uuid) {
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, embed_opt_out) \
         VALUES ($1, 'opted-out-mid-run', 0, 'goal', '{}'::jsonb, true)",
    )
    .bind(workflow)
    .execute(pool)
    .await
    .expect("seed workflow");
    executes(pool, workflow, claim).await;
}

const LEAVING: [(&str, Change); 4] = [
    ("sealed", Change::Seal),
    ("retired", Change::Retire),
    ("telemetry", Change::Telemetry),
    ("opted out", Change::OptOut),
];

/// A claim that leaves the embedded population after the run selected it, and
/// before its turn, is neither sent nor stored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_leaves_the_population_before_its_turn_is_not_sent(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-turn").await;
    let first = viewer_fixture::seed_group_claim(&pool, agent, group, "first").await;
    let mut changes = Vec::new();
    for (text, change) in LEAVING {
        let claim = viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
        changes.push(("first", change, claim));
    }
    let provider = ChangesClaims::new(&pool, group, changes);

    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
        .await
        .expect("run");
    assert_eq!(provider.sent(), ["first"]);
    assert_eq!((done.written, done.skipped, done.failed), (1, 4, 0));
    let stored: Vec<Uuid> = world.stored().await.into_iter().map(|r| r.0).collect();
    assert_eq!(stored, [first]);
}

/// The window that remains: a claim that leaves the population during its own
/// request has been sent, and its vector is not stored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_leaves_the_population_during_its_request_is_not_stored(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-window").await;
    let first = viewer_fixture::seed_group_claim(&pool, agent, group, "first").await;
    let mut changes = Vec::new();
    for (text, change) in LEAVING {
        let claim = viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
        changes.push((text, change, claim));
    }
    let provider = ChangesClaims::new(&pool, group, changes);

    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
        .await
        .expect("run");
    assert_eq!(
        provider.sent(),
        ["first", "sealed", "retired", "telemetry", "opted out"]
    );
    let stored: Vec<Uuid> = world.stored().await.into_iter().map(|r| r.0).collect();
    assert_eq!(stored, [first]);
    assert_eq!((done.written, done.skipped, done.failed), (1, 4, 0));
}

/// A vector is stored only on the text it was made from: a claim edited during
/// its own request keeps none, and the next run embeds the new text.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_edited_during_its_request_is_not_stored(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-edit").await;
    let kept = viewer_fixture::seed_group_claim(&pool, agent, group, "kept").await;
    let edited = viewer_fixture::seed_group_claim(&pool, agent, group, "original").await;
    let changes = vec![("original", Change::Edit, edited)];
    let provider = ChangesClaims::new(&pool, group, changes);

    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
        .await
        .expect("run");
    assert_eq!(provider.sent(), ["kept", "original"]);
    assert_eq!((done.written, done.skipped, done.failed), (1, 1, 0));
    let stored: Vec<Uuid> = world.stored().await.into_iter().map(|r| r.0).collect();
    assert_eq!(stored, [kept]);

    let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
        .await
        .expect("run again");
    assert_eq!(provider.sent()[2..], ["edited"]);
    assert_eq!((done.written, done.skipped, done.failed), (1, 0, 0));
}

/// Retiring the space ends the run before the next text is sent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_ends_when_the_space_is_retired(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-retired").await;
    for text in ["one", "two", "three", "four"] {
        viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
    }
    let changes = vec![("two", Change::RetireSpace, world.space)];
    let provider = ChangesClaims::new(&pool, group, changes);
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
        .await
        .expect("run");
    assert_eq!(provider.sent(), ["one", "two"]);
    assert_eq!((done.written, done.failed, done.stopped), (1, 1, true));
}

/// A server that hangs costs a timeout per request, so the run probes it after
/// three, not after a whole page. If the probe is answered the texts are at
/// fault, and the run goes on to the claims behind them.
#[sqlx::test(migrations = "../../migrations")]
async fn three_unanswered_requests_end_the_run_only_if_the_probe_fails(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-hung").await;
    for text in ["slow 1", "slow 2", "slow 3", "slow 4", "slow 5", "good"] {
        viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
    }
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    for (hung, sent, counts) in [(true, 3, (0, 3, true)), (false, 6, (1, 5, false))] {
        let mut provider = ChangesClaims::new(&pool, group, Vec::new());
        provider.hung = hung;
        let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
            .await
            .expect("run");
        assert_eq!(provider.sent().len(), sent, "hung: {hung}");
        assert_eq!((done.written, done.failed, done.stopped), counts);
    }
}

/// Only unanswered requests in a row ask the probe: an answer between them
/// shows that the server is there, even if the probe would fail.
#[sqlx::test(migrations = "../../migrations")]
async fn an_answer_between_unanswered_requests_starts_the_count_again(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-mixed").await;
    for text in ["slow 1", "good 1", "slow 2", "good 2", "slow 3", "good 3"] {
        viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
    }
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let mut provider = ChangesClaims::new(&pool, group, Vec::new());
    provider.hung = true;
    let done = backfill_space(&pool, &viewer, &provider, world.space, 100)
        .await
        .expect("run");
    assert_eq!((done.written, done.failed, done.stopped), (3, 3, false));
}

/// While the probe is answered, whole pages of failing claims do not end the
/// run, whatever the page size.
#[sqlx::test(migrations = "../../migrations")]
async fn whole_failed_pages_do_not_end_the_run_while_the_probe_is_answered(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-pages").await;
    for i in 0..10 {
        viewer_fixture::seed_group_claim(&pool, agent, group, &format!("slow {i}")).await;
    }
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    for limit in 1..=3 {
        viewer_fixture::seed_group_claim(&pool, agent, group, &format!("good {limit}")).await;
        let provider = ChangesClaims::new(&pool, group, Vec::new());
        let done = backfill_space(&pool, &viewer, &provider, world.space, limit)
            .await
            .expect("run");
        assert_eq!(
            (done.written, done.failed, done.stopped),
            (1, 10, false),
            "limit {limit}"
        );
    }
}

/// A run that ends early exits 2 even if no claim failed: here the space is
/// retired by the commit that stores the first vector.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stopped_run_with_no_failed_claim_exits_2(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-stopped").await;
    for text in ["one", "two"] {
        viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
    }
    sqlx::raw_sql(
        "CREATE FUNCTION retire_the_space() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
           SET search_path = public AS $$ \
         BEGIN \
             UPDATE embedding_spaces SET retired_at = now() WHERE id = NEW.space_id; \
             RETURN NULL; \
         END $$; \
         CREATE TRIGGER retire_the_space AFTER INSERT ON claim_embeddings \
             FOR EACH ROW EXECUTE FUNCTION retire_the_space();",
    )
    .execute(&pool)
    .await
    .expect("retire the space on the first vector");

    let out = world.run(&["--space", SPACE]).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("1 claims embedded in space local-test-4, 0 skipped, 0 failed"),
        "CALIBRATION: nothing failed: {stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("the embedding space is retired"),
        "{stderr}"
    );
    assert_eq!(out.status.code(), Some(2), "{stderr}");
}

/// A refusal that is not about the claim's state is a failure, not a skip.
#[sqlx::test(migrations = "../../migrations")]
async fn a_vector_the_space_refuses_is_a_failure(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-refused").await;
    viewer_fixture::seed_group_claim(&pool, agent, group, "first").await;
    let provider = ChangesClaims::new(&pool, group, Vec::new());
    // The provider's vectors have 4 dimensions; this space takes 1536.
    let other = EmbeddingSpaceRepository::by_name(&pool, "openai-3-small-1536")
        .await
        .expect("read space")
        .expect("seeded by migration 420");
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let done = backfill_space(&pool, &viewer, &provider, other.id, 100)
        .await
        .expect("run");
    assert_eq!((done.written, done.skipped, done.failed), (0, 0, 1));
}

/// Claims that fail every time do not hold up the claims behind them, however
/// small the limit, and each is named.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_that_always_fail_do_not_block_the_ones_behind_them(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    world.refuse_texts("bad").await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-queue").await;
    let seed = |text: &'static str| viewer_fixture::seed_group_claim(&pool, agent, group, text);
    // One creation time for the three, so paging must break the tie by id.
    let mut bad = Vec::new();
    for text in ["bad 1", "bad 2", "bad 3"] {
        let claim = seed(text).await;
        set(&pool, claim, "created_at = '2020-01-01T00:00:00Z'").await;
        bad.push(claim);
    }
    let first = seed("good 1").await;
    set(&pool, first, "created_at = '2020-01-02T00:00:00Z'").await;
    let second = seed("good 2").await;

    for stored in [vec![first], vec![first, second]] {
        let out = world.run(&["--space", SPACE, "--limit", "1"]).await;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("1 claims embedded in space local-test-4, 0 skipped, 3 failed"),
            "{stdout}"
        );
        for claim in &bad {
            assert!(stderr.contains(&claim.to_string()), "{claim}: {stderr}");
        }
        let mut now: Vec<Uuid> = world.stored().await.into_iter().map(|r| r.0).collect();
        let mut want = stored;
        now.sort();
        want.sort();
        assert_eq!(now, want);
    }
}

/// A server that stops answering ends the run after one page, instead of
/// failing every claim there is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_ends_when_the_server_stops_answering(pool: PgPool) {
    let world = World::new(&pool, MODEL).await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "local-down").await;
    for text in ["one", "two", "three"] {
        viewer_fixture::seed_group_claim(&pool, agent, group, text).await;
    }
    // Answers the connect probe, then nothing else.
    Mock::given(method("POST"))
        .and(path("/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json([[3.0, 4.0, 0.0, 0.0]]))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&world.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/embed"))
        .respond_with(ResponseTemplate::new(503))
        .with_priority(2)
        .mount(&world.server)
        .await;

    let out = world.run(&["--space", SPACE, "--limit", "1"]).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("no longer answers"), "{stderr}");
    let sent = world.sent().await;
    assert_eq!(sent.len(), 3, "probe, one claim, probe: {sent:?}");
    assert_eq!(world.stored().await, []);
}
