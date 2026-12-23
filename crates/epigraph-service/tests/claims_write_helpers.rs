//! The claim write path's helpers in `epigraph_service::claims` (backlog
//! 371bd58a): defined there and nowhere else (the claim INSERT core
//! included), the verb-edge emit keeps its
//! SAVEPOINT semantics, and the post-commit embed stores through the author's
//! stamp with the host's own embedder, reusing a vector the caller already has.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use epigraph_crypto::AgentSigner;
use epigraph_service::claims::{
    embed_claim_author_stamped, emit_verb_edge_best_effort, EmbeddingSource,
};
use epigraph_service::{Ctx, ServiceError, ServiceHost};
use sqlx::PgPool;
use uuid::Uuid;

/// The functions only `crates/epigraph-service/src/claims.rs` may define.
const CLAIMS_ONLY: &[&str] = &[
    "claim_tenancy_report",
    "create_claim_idempotent",
    "create_claim_idempotent_gated",
    "embed_claim_author_stamped",
    "embed_claim_author_stamped_for",
    "emit_verb_edge_best_effort",
    "store_embedding_author_stamped",
    "store_embedding_author_stamped_for",
    "submission_evidence",
    "wire_ds_for_new_claim_in_tx",
    "write_submission",
];

fn crates_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Each `fn <name>` definition of a [`CLAIMS_ONLY`] name in `text`.
fn definitions(text: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for name in CLAIMS_ONLY {
        let needle = format!("fn {name}");
        for (at, _) in text.match_indices(&needle) {
            let next = text[at + needle.len()..].chars().next();
            // `fn embed_claim_author_stamped` must not also count `..._for`.
            if next.is_some_and(|c| c == '(' || c == '<' || c.is_whitespace()) {
                found.push(*name);
            }
        }
    }
    found
}

/// A second definition in a front end is how two copies of the stamped store
/// would drift; the MCP server's `claim_helper` re-exports these instead.
#[test]
fn the_service_crate_holds_the_only_claim_helper_definitions() {
    let root = crates_root();
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&root).expect("read crates/") {
        rust_files(&krate.expect("crate dir").path().join("src"), &mut files);
    }
    assert!(files.len() > 200, "the scan saw only {} files", files.len());

    let home = root.join("epigraph-service/src/claims.rs");
    let mut at_home = Vec::new();
    let mut elsewhere = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source");
        for name in definitions(&text) {
            if *file == home {
                at_home.push(name);
            } else {
                elsewhere.push(format!("{}: fn {name}", file.display()));
            }
        }
    }
    at_home.sort_unstable();
    let mut expected = CLAIMS_ONLY.to_vec();
    expected.sort_unstable();
    assert_eq!(
        at_home, expected,
        "epigraph-service/src/claims.rs defines each of these exactly once"
    );
    assert!(
        elsewhere.is_empty(),
        "a second definition outside the service crate (re-export the service crate's \
         instead):\n{}",
        elsewhere.join("\n")
    );
}

#[test]
fn the_definition_scan_tells_the_plain_and_grant_forms_apart() {
    assert_eq!(
        definitions("pub async fn embed_claim_author_stamped<H>(\n"),
        vec!["embed_claim_author_stamped"]
    );
    assert_eq!(
        definitions("pub async fn embed_claim_author_stamped_for<H>(\n"),
        vec!["embed_claim_author_stamped_for"]
    );
    assert!(definitions("embed_claim_author_stamped(server, a)").is_empty());
}

/// A host over a [`Ctx`] whose embedder answers a fixed 1536-d vector (or
/// fails), counting its calls.
struct Host {
    ctx: Ctx,
    calls: AtomicUsize,
    fail: bool,
}

impl ServiceHost for Host {
    type Error = ServiceError;
    fn ctx(&self) -> &Ctx {
        &self.ctx
    }
    fn service_error(e: ServiceError) -> ServiceError {
        e
    }
}

impl EmbeddingSource for Host {
    fn generate_embedding(
        &self,
        _text: &str,
    ) -> impl std::future::Future<Output = Result<Vec<f32>, String>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail;
        async move {
            if fail {
                Err("provider down".to_string())
            } else {
                Ok(vec![0.25; 1536])
            }
        }
    }
}

fn signer() -> Arc<AgentSigner> {
    Arc::new(AgentSigner::from_bytes(&[0x5Eu8; 32]).expect("signer"))
}

/// A connection URL for the per-test database `pool` is on (the
/// `DATABASE_URL` the harness was given, with its database swapped).
async fn database_url_for(pool: &PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database()");
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let (authority, query) = match base.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (base.as_str(), None),
    };
    let prefix = authority
        .trim_end_matches('/')
        .rsplit_once('/')
        .expect("DATABASE_URL carries a database path")
        .0;
    match query {
        Some(q) => format!("{prefix}/{db}?{q}"),
        None => format!("{prefix}/{db}"),
    }
}

/// An agent with its personal group (the `did_key` production derives) and a
/// live `admin` membership in it: an author with write authority.
async fn seed_author(pool: &PgPool) -> (Uuid, Uuid) {
    let agent = Uuid::new_v4();
    let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:personal:' || $2::text, ''::bytea, 'personal', $2) \
         RETURNING id",
    )
    .bind(format!("claims-write-helpers:{agent}"))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");
    (agent, group)
}

/// A current claim by `agent` with no embedding, `visibility` in `group`.
async fn seed_claim(pool: &PgPool, agent: Uuid, group: Uuid, visibility: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, $5, $6)",
    )
    .bind(id)
    .bind(format!("claims-write-helpers {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn scoped_host(pool: &PgPool, fail: bool) -> Host {
    let scoped = epigraph_db::ScopedPool::connect(
        &database_url_for(pool).await,
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool::connect");
    Host {
        ctx: Ctx::new(pool.clone(), signer(), None).with_scoped_pool(scoped),
        calls: AtomicUsize::new(0),
        fail,
    }
}

async fn has_embedding(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read embedding")
}

/// The embed generates through the host's own embedder and stores the vector
/// on the author's stamp: the author's own group-private claim gets it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_embed_stores_the_hosts_vector_on_the_authors_claim(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let claim = seed_claim(&pool, author, group, "group").await;
    let host = scoped_host(&pool, false).await;

    let embedded =
        embed_claim_author_stamped(&host, author, claim, "embed me", None, "probe_tool").await;

    assert!(embedded, "the vector must land on the author's claim");
    assert_eq!(host.calls.load(Ordering::SeqCst), 1, "one provider call");
    assert!(has_embedding(&pool, claim).await);
}

/// A vector the caller already generated (the novelty gate's) is stored as
/// is: the provider is not called a second time.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pending_vector_is_stored_without_a_second_provider_call(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let claim = seed_claim(&pool, author, group, "group").await;
    let host = scoped_host(&pool, true).await;
    let pending = epigraph_db::pgvector_literal(&vec![0.5f32; 1536]);

    let embedded =
        embed_claim_author_stamped(&host, author, claim, "pending", Some(pending), "probe_tool")
            .await;

    assert!(embedded, "the pending vector must be stored");
    assert_eq!(host.calls.load(Ordering::SeqCst), 0, "no provider call");
    assert!(has_embedding(&pool, claim).await);
}

/// A provider failure is reported as "not embedded" and writes nothing: the
/// claim is already committed and must not be unwound.
#[sqlx::test(migrations = "../../migrations")]
async fn a_provider_failure_is_not_embedded_and_writes_nothing(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let claim = seed_claim(&pool, author, group, "group").await;
    let host = scoped_host(&pool, true).await;

    let embedded =
        embed_claim_author_stamped(&host, author, claim, "fails", None, "probe_tool").await;

    assert!(!embedded);
    assert_eq!(host.calls.load(Ordering::SeqCst), 1);
    assert!(!has_embedding(&pool, claim).await);
}

/// The store is gated by the author's WRITABLE groups, not by authorship: a
/// claim the author wrote but that another agent's group owns is refused
/// (the statement's spliced `{WRITABLE:c}` qual matches no row), while the
/// same host still embeds the author's own claim. `#[sqlx::test]` is a
/// BYPASSRLS superuser, so this is the in-query half of the tenancy argument;
/// the app-role MCP suites carry the `WITH CHECK` half.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_in_a_group_the_author_cannot_write_is_not_embedded(pool: PgPool) {
    let (author, own_group) = seed_author(&pool).await;
    let (_other, other_group) = seed_author(&pool).await;
    let foreign = seed_claim(&pool, author, other_group, "group").await;
    let own = seed_claim(&pool, author, own_group, "group").await;
    let host = scoped_host(&pool, false).await;

    // CALIBRATION: the same host and author do embed a claim they may write,
    // so the refusal below is the group gate's, not a broken stamp's.
    assert!(
        embed_claim_author_stamped(&host, author, own, "own", None, "probe_tool").await,
        "CALIBRATION: the author's own claim must embed"
    );
    assert!(has_embedding(&pool, own).await);

    let embedded =
        embed_claim_author_stamped(&host, author, foreign, "foreign", None, "probe_tool").await;

    assert!(
        !embedded,
        "a claim in a group the author does not write must not be embedded"
    );
    assert!(
        !has_embedding(&pool, foreign).await,
        "no vector may land on a claim the author's viewer cannot write"
    );
}

/// With no `ScopedPool` the store refuses rather than falling back to the
/// plain pool: the vector is not stored even though one was in hand.
#[sqlx::test(migrations = "../../migrations")]
async fn a_host_without_a_scoped_pool_stores_nothing(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let claim = seed_claim(&pool, author, group, "group").await;
    let host = Host {
        ctx: Ctx::new(pool.clone(), signer(), None),
        calls: AtomicUsize::new(0),
        fail: false,
    };

    let embedded =
        embed_claim_author_stamped(&host, author, claim, "unscoped", None, "probe_tool").await;

    assert!(!embedded, "no ScopedPool: nothing may be stored");
    assert!(!has_embedding(&pool, claim).await);
}

async fn edges_to(pool: &PgPool, claim: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM edges WHERE target_id = $1 AND relationship = $2")
        .bind(claim)
        .bind(relationship)
        .fetch_one(pool)
        .await
        .expect("count edges")
}

/// An emitted verb-edge lands with the caller's transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn an_emitted_verb_edge_commits_with_the_transaction(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let claim = seed_claim(&pool, author, group, "group").await;

    let mut tx = pool.begin().await.expect("begin");
    emit_verb_edge_best_effort(
        &mut tx,
        author,
        "agent",
        claim,
        "claim",
        "AUTHORED",
        Some(serde_json::json!({"tool": "probe_tool"})),
        "probe_tool",
        None,
    )
    .await
    .expect("emit");
    tx.commit().await.expect("commit");

    assert_eq!(edges_to(&pool, claim, "AUTHORED").await, 1);
}

/// A refused verb-edge is rolled back to its SAVEPOINT alone: the call
/// answers `Ok`, the outer transaction stays usable (a swallowed error would
/// leave it aborted, 25P02) and commits, and only the edge is missing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_verb_edge_rolls_back_alone_and_the_transaction_commits(pool: PgPool) {
    let (author, group) = seed_author(&pool).await;
    let claim = seed_claim(&pool, author, group, "group").await;
    sqlx::query(
        "ALTER TABLE edges ADD CONSTRAINT no_authored_edges_for_test \
         CHECK (relationship != 'AUTHORED') NOT VALID",
    )
    .execute(&pool)
    .await
    .expect("add the refusing constraint");

    let mut tx = pool.begin().await.expect("begin");
    emit_verb_edge_best_effort(
        &mut tx,
        author,
        "agent",
        claim,
        "claim",
        "AUTHORED",
        None,
        "probe_tool",
        None,
    )
    .await
    .expect("a refused edge is logged and answered Ok");
    emit_verb_edge_best_effort(
        &mut tx,
        author,
        "agent",
        claim,
        "claim",
        "DERIVED_FROM",
        None,
        "probe_tool",
        None,
    )
    .await
    .expect("the transaction is still usable for the next edge");
    let still_usable: i64 = sqlx::query_scalar("SELECT 1::bigint")
        .fetch_one(&mut *tx)
        .await
        .expect("the outer transaction must not be aborted");
    assert_eq!(still_usable, 1);
    tx.commit()
        .await
        .expect("only the refused edge was rolled back");

    assert_eq!(edges_to(&pool, claim, "AUTHORED").await, 0);
    assert_eq!(edges_to(&pool, claim, "DERIVED_FROM").await, 1);
}
