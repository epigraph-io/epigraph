//! Migration 375's embedding outbox through the HTTP write path and the drain's
//! handler (backlog ccb47d69).
//!
//! * `POST /api/v1/claims`, served on the APPLICATION ROLE (the state is built
//!   as `bin/server.rs` builds it, `AppState::with_scoped_pool` over an
//!   `epigraph_app` pool), commits its claim with exactly one pending
//!   `embedding_generation` job whose payload deserializes as
//!   `EpiGraphJob::EmbeddingGeneration` naming that claim.
//! * The route writes `labels` and `properties` by UPDATE after its INSERT,
//!   in the same transaction, so a claim posted with the `telemetry` label or
//!   a `properties.event` is decided at COMMIT and enqueues nothing. Verified
//!   to fail with 375's trigger made non-deferred (a plain AFTER INSERT
//!   trigger sees the row as INSERTed and enqueues for both).
//! * A `fully_private` claim, sealed inside its insert transaction, enqueues
//!   nothing: the trigger's body re-checks the seal at COMMIT.
//! * A claim sealed AFTER its commit keeps the job the trigger wrote; that job
//!   is skipped by the production `ConfigurableEmbeddingHandler` over
//!   `ClaimEmbeddingJobService` without a provider call and without writing a
//!   vector; its unsealed
//!   sibling's job, run the same way, writes one (the calibration that the
//!   handler and provider are wired).
//!
//! The harness pool (`#[sqlx::test]`'s superuser) seeds and reads back only.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use epigraph_api::embedding_restore::ClaimEmbeddingJobService;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{
    EmbeddingConfig, EmbeddingError, EmbeddingService, MockProvider, TokenUsage,
};
use epigraph_jobs::{ConfigurableEmbeddingHandler, EpiGraphJob, JobHandler};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Serve the router on the application role, as `bin/server.rs` builds it.
async fn spawn_app(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>) {
    spawn_app_shaped(pool, false).await
}

/// [`spawn_app`], or (`raw_superuser`) the same router with its stamped pool on
/// the application role but its raw `db_pool` on the harness superuser. A
/// `fully_private` create reads the group's current key epoch on the raw pool,
/// which on the application role sees no `group_key_epochs` row and answers 400
/// before the write (a separate, older defect `group_routes_app_role.rs`
/// documents). The claim and its `claim_encryption` row are still written on
/// the stamped application-role transaction, so the trigger is exercised as in
/// production.
async fn spawn_app_shaped(pool: &PgPool, raw_superuser: bool) -> (SocketAddr, oneshot::Sender<()>) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let state = if raw_superuser {
        let mut st = AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
        st.scoped = Some(scoped);
        st
    } else {
        AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback()
    };
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx)
}

/// `POST /api/v1/claims` as `agent`; the created claim's id.
async fn post_claim(addr: SocketAddr, agent: Uuid, extra: Value) -> Uuid {
    let mut body = json!({
        "content": format!("outbox http claim {}", Uuid::new_v4()),
        "agent_id": agent,
        "if_not_exists": true,
    });
    if let (Some(o), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/claims"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    assert!(status == 200 || status == 201, "{status} {text}");
    let out: Value = serde_json::from_str(&text).expect("json body");
    out["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no claim id in {out}"))
}

/// `(id, state, payload)` of every `embedding_generation` job naming `claim`.
async fn jobs_for(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, String, Value)> {
    sqlx::query_as(
        "SELECT id, state::text, payload FROM jobs \
          WHERE job_type = 'embedding_generation' \
            AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read embedding jobs")
}

/// Every `embedding_generation` job in the queue.
async fn embedding_job_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs WHERE job_type = 'embedding_generation'")
        .fetch_one(pool)
        .await
        .expect("count embedding jobs")
}

async fn committed(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM claims WHERE id = $1)")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the claim")
}

/// (1) HTTP half: one claim, one pending job, the serde payload.
#[sqlx::test(migrations = "../../migrations")]
async fn post_claims_commits_its_claim_and_exactly_one_pending_embedding_job(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let (agent, _home) = fixture::seed_agent_with_group(&pool, "outbox-http").await;

    let claim = post_claim(addr, agent, json!({})).await;
    assert!(committed(&pool, claim).await, "the claim is committed");
    let jobs = jobs_for(&pool, claim).await;
    assert_eq!(
        jobs.len(),
        1,
        "POST /api/v1/claims must leave exactly one embedding job: {jobs:?}"
    );
    let (_, state, payload) = &jobs[0];
    assert_eq!(state, "pending");
    let job: EpiGraphJob = serde_json::from_value(payload.clone())
        .unwrap_or_else(|e| panic!("the payload must deserialize as EpiGraphJob ({e}): {payload}"));
    let EpiGraphJob::EmbeddingGeneration { claim_id } = job else {
        panic!("the payload must be EmbeddingGeneration: {payload}");
    };
    assert_eq!(claim_id, claim);
    assert_eq!(
        payload,
        &serde_json::to_value(EpiGraphJob::EmbeddingGeneration { claim_id: claim }).unwrap()
    );
}

/// (5) HTTP half: the route's labels and properties are UPDATEs after its
/// INSERT, and the trigger decides at COMMIT, so a telemetry or an event
/// claim posted through it enqueues nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn post_claims_with_telemetry_or_an_event_enqueues_no_job(pool: PgPool) {
    let (addr, _stop) = spawn_app(&pool).await;
    let (agent, _home) = fixture::seed_agent_with_group(&pool, "outbox-http-tel").await;

    let telemetry = post_claim(addr, agent, json!({"labels": ["src:host", "telemetry"]})).await;
    let event = post_claim(addr, agent, json!({"properties": {"event": "session.end"}})).await;
    let labelled = post_claim(
        addr,
        agent,
        json!({"labels": ["src:host"], "properties": {"kind": "note"}}),
    )
    .await;

    for (what, claim) in [("telemetry", telemetry), ("event", event)] {
        assert!(
            committed(&pool, claim).await,
            "fixture: the {what} claim exists"
        );
    }
    let labels: Vec<String> = sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(telemetry)
        .fetch_one(&pool)
        .await
        .expect("read labels");
    assert!(
        labels.iter().any(|l| l == "telemetry"),
        "fixture: the route wrote the telemetry label: {labels:?}"
    );
    assert_eq!(
        jobs_for(&pool, labelled).await.len(),
        1,
        "CALIBRATION: a labelled claim with properties but no event gets its job"
    );
    assert_eq!(jobs_for(&pool, telemetry).await.len(), 0, "telemetry label");
    assert_eq!(jobs_for(&pool, event).await.len(), 0, "properties.event");
}

/// A keyed team group with `admin` as its admin and an active epoch 0, as
/// `POST /api/v1/groups` creates it.
async fn team_group(pool: &PgPool, admin: Uuid, seed: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key = blake3::hash(seed.as_bytes());
    let did = epigraph_crypto::DidKey::from_public_key(key.as_bytes())
        .as_str()
        .to_string();
    epigraph_db::GroupRepository::create_with_admin(
        pool,
        id,
        Some(seed),
        &did,
        key.as_bytes(),
        None,
        admin,
    )
    .await
    .expect("seed a team group");
    id
}

/// The `fully_private` create tier is retired (main, #1216): `POST
/// /api/v1/claims` refuses it with 400 before any write, so the tier can
/// neither seal a claim inside its insert transaction nor queue an embedding
/// job. A public claim posted on the same router gets its job (the
/// calibration). With that tier gone no HTTP path seals a claim in its insert
/// transaction; 375's seal clause is still pinned at the handler by
/// `a_sealed_claims_job_is_skipped_without_writing_a_vector`.
#[sqlx::test(migrations = "../../migrations")]
async fn post_claims_fully_private_is_refused_and_enqueues_no_job(pool: PgPool) {
    let (addr, _stop) = spawn_app_shaped(&pool, true).await;
    let (agent, _home) = fixture::seed_agent_with_group(&pool, "outbox-http-private").await;
    let group = team_group(&pool, agent, "outbox-http-private-group").await;
    let before = embedding_job_count(&pool).await;

    let content = format!("outbox http sealed claim {}", Uuid::new_v4());
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/claims"))
        .bearer_auth(&token)
        .json(&json!({
            "content": content,
            "agent_id": agent,
            "if_not_exists": false,
            "privacy_tier": "fully_private",
            "group_id": group,
            "encrypted_content": "AAAA",
            "encryption_epoch": 0,
        }))
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    assert_eq!(
        status, 400,
        "the retired fully_private tier is refused: {text}"
    );
    let written: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
        .bind(&content)
        .fetch_one(&pool)
        .await
        .expect("count the refused claim");
    assert_eq!(written, 0, "the refused create writes no claim");

    let public = post_claim(addr, agent, json!({})).await;
    assert_eq!(
        jobs_for(&pool, public).await.len(),
        1,
        "CALIBRATION: a public claim on the same router gets its job"
    );
    assert_eq!(
        embedding_job_count(&pool).await - before,
        1,
        "only the public claim queued an embedding job"
    );
}

/// A real `EmbeddingService` over `MockProvider` that counts `generate` calls.
struct CountingProvider {
    inner: MockProvider,
    calls: AtomicUsize,
}

#[epigraph_jobs::async_trait]
impl EmbeddingService for CountingProvider {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.generate(text).await
    }

    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        let mut out = Vec::with_capacity(texts.len());
        for t in texts {
            out.push(self.generate(t).await?);
        }
        Ok(out)
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn token_usage(&self) -> TokenUsage {
        self.inner.token_usage()
    }

    fn reset_token_usage(&self) {
        self.inner.reset_token_usage();
    }

    async fn health_check(&self) -> Result<(), EmbeddingError> {
        self.inner.health_check().await
    }
}

/// A `claim_encryption` row for a group-private claim (migration 081 refuses
/// a seal on a public one).
async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed the group key epoch the FK requires");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a claim_encryption row");
}

async fn has_vector(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the claim's vector")
}

/// The job the trigger wrote for `claim`, as the queue yields it.
async fn trigger_job(pool: &PgPool, claim: Uuid) -> epigraph_jobs::Job {
    let jobs = jobs_for(pool, claim).await;
    assert_eq!(
        jobs.len(),
        1,
        "the claim's insert must have enqueued exactly one embedding job: {jobs:?}"
    );
    epigraph_jobs::JobQueue::get(
        &epigraph_jobs::PostgresJobQueue::new(pool.clone()),
        epigraph_jobs::JobId::from_uuid(jobs[0].0),
    )
    .await
    .expect("the queue yields the enqueued job")
}

/// (6) A sealed claim's job is completed by the handler as a skip, with no
/// provider call and no vector written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claims_job_is_skipped_without_writing_a_vector(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "outbox-sealed").await;
    let sealed = fixture::seed_group_claim(&pool, agent, group, "outbox: sealed later").await;
    let open = fixture::seed_group_claim(&pool, agent, group, "outbox: stays open").await;
    seal(&pool, sealed, group).await;
    let sealed_job = trigger_job(&pool, sealed).await;
    let open_job = trigger_job(&pool, open).await;

    let provider = Arc::new(CountingProvider {
        inner: MockProvider::new(EmbeddingConfig::openai(1536)),
        calls: AtomicUsize::new(0),
    });
    let scoped = Arc::new(fixture::scoped_pool(&pool).await);
    let handler = ConfigurableEmbeddingHandler::new(Arc::new(ClaimEmbeddingJobService::new(
        scoped,
        provider.clone(),
    )));

    let skipped = handler
        .handle(&sealed_job)
        .await
        .expect("a sealed claim is owed no vector, so its job must not fail");
    assert_eq!(skipped.output["skipped"], "not_in_embedded_population");
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        0,
        "the sealed claim's text must never reach the provider"
    );
    assert!(
        !has_vector(&pool, sealed).await,
        "no vector may be written onto a sealed row"
    );

    handler
        .handle(&open_job)
        .await
        .expect("CALIBRATION: the unsealed sibling's job embeds");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert!(
        has_vector(&pool, open).await,
        "CALIBRATION: the unsealed sibling now has a vector"
    );
}
