//! The novelty gate CORROBORATES instead of suppressing (backlog 4f4c6175),
//! inserts the caller's own flagged claim when it may not attach (backlog
//! 5578f693), and never moves a public claim's cached belief from a narrower
//! scope (backlog fef24216), measured on the APPLICATION ROLE.
//!
//! # How the gate is made to fire
//!
//! `McpEmbedder::with_generator` replaces the provider, so nothing leaves the
//! process. [`bag_of_words_vector`] embeds the SET of lower-cased words of a
//! text, so a reordering of the same words (the paraphrases below) embeds to
//! the same vector, at cosine distance 0, which is inside every band, while
//! unrelated texts land near distance 1. The distance is computed by pgvector
//! and the decision runs through the real `submit_claim` / `memorize` paths.
//!
//! # Why the application role
//!
//! The server is built from ONE `ScopedPool` logged in as `epigraph_app` (as
//! `main.rs` builds it), so every write below meets row security and migration
//! 114's writer-owned attach exactly as in production. The superuser `pool`
//! only seeds fixtures and reads rows back for the assertions.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_crypto::{AgentSigner, ContentHasher};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::types::{MemorizeParams, SubmitClaimParams};
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use sqlx::PgPool;
use uuid::Uuid;

const DIM: usize = 1536;

/// A deterministic vector for the SET of lower-cased alphanumeric words of
/// `text` (see the module docs).
fn bag_of_words_vector(text: &str) -> Vec<f32> {
    let lowered = text.to_lowercase();
    let mut words: Vec<&str> = lowered
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    words.sort_unstable();
    words.dedup();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in words.join(" ").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let mut out = Vec::with_capacity(DIM);
    for _ in 0..DIM {
        h ^= h << 13;
        h ^= h >> 7;
        h ^= h << 17;
        let top = u16::try_from(h >> 48).expect("the top 16 bits fit a u16");
        out.push(f32::from(top) - 32_768.0);
    }
    out
}

/// A server built ONLY from an application-role `ScopedPool` (the plain pool
/// is its `inner()`, as in `main.rs`), whose embedder answers with
/// [`bag_of_words_vector`].
async fn app_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&plain)
        .await
        .expect("current_user");
    assert_eq!(
        role, "epigraph_app",
        "PREMISE: the server's plain pool must be the application role"
    );
    let embedder = McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|text: &str| {
            Ok(bag_of_words_vector(text))
        }));
    let signer = AgentSigner::from_bytes(&[0x4cu8; 32]).expect("signer");
    let server = EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped);
    server.server_agent_id().await.expect("server agent");
    server
}

/// The canonical binary frame, get-or-create, on the superuser pool.
async fn binary_truth(pool: &PgPool) {
    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM frames WHERE name = 'binary_truth'")
            .fetch_optional(pool)
            .await
            .expect("read binary_truth");
    if existing.is_none() {
        epigraph_db::FrameRepository::create(
            pool,
            "binary_truth",
            Some("canonical binary frame"),
            &["TRUE".to_string(), "FALSE".to_string()],
        )
        .await
        .expect("binary_truth");
    }
}

/// An HTTP caller token naming `agent`.
fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("viewer")
}

/// A keyed TEAM group with no members.
async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

fn submit(
    content: &str,
    evidence: &str,
    visibility: &str,
    group: Option<Uuid>,
    labels: &[&str],
) -> SubmitClaimParams {
    SubmitClaimParams {
        content: content.to_string(),
        methodology: "direct_observation".to_string(),
        evidence_data: evidence.to_string(),
        evidence_type: "empirical".to_string(),
        confidence: 0.8,
        source_url: None,
        reasoning: None,
        labels: labels.iter().map(ToString::to_string).collect(),
        novelty_threshold: None,
        visibility: Some(visibility.to_string()),
        group_id: group.map(|g| g.to_string()),
        dataset: None,
    }
}

/// `agent` submits through MCP; the response body.
async fn submit_as(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    params: SubmitClaimParams,
) -> serde_json::Value {
    let what = params.content.clone();
    tools::claims::submit_claim(
        server,
        &viewer(pool, agent).await,
        params,
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
    .unwrap_or_else(|e| panic!("submit {what:?}: {e:?}"))
}

/// What a claim's row and its derived rows look like, for before/after
/// comparisons. The cached belief is read as TEXT, so "unchanged" means
/// byte-identical.
#[derive(Debug, PartialEq)]
struct ClaimState {
    truth_value: String,
    labels: Vec<String>,
    belief: Option<String>,
    plausibility: Option<String>,
    pignistic_prob: Option<String>,
    evidence_rows: i64,
    bba_rows: i64,
}

async fn claim_state(pool: &PgPool, claim: Uuid) -> ClaimState {
    let (truth_value, labels, belief, plausibility, pignistic_prob): (
        String,
        Vec<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT truth_value::text, labels, belief::text, plausibility::text, \
                pignistic_prob::text \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("claim row");
    let evidence_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("evidence count");
    let bba_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("bba count");
    ClaimState {
        truth_value,
        labels,
        belief,
        plausibility,
        pignistic_prob,
        evidence_rows,
        bba_rows,
    }
}

async fn claims_with_content(
    pool: &PgPool,
    content: &str,
) -> Vec<(Uuid, Uuid, String, Vec<String>)> {
    sqlx::query_as(
        "SELECT id, owner_group_id, visibility::text, labels FROM claims WHERE content_hash = $1",
    )
    .bind(ContentHasher::hash(content.as_bytes()).as_slice())
    .fetch_all(pool)
    .await
    .expect("claims by content")
}

/// `(id, owner_group_id, visibility, writer_owned)` of the evidence rows on
/// `claim` whose body is `evidence_data`.
async fn evidence_with_body(
    pool: &PgPool,
    claim: Uuid,
    evidence_data: &str,
) -> Vec<(Uuid, Uuid, String, bool)> {
    sqlx::query_as(
        "SELECT id, owner_group_id, visibility::text, writer_owned FROM evidence \
          WHERE claim_id = $1 AND content_hash = $2",
    )
    .bind(claim)
    .bind(ContentHasher::hash(evidence_data.as_bytes()).as_slice())
    .fetch_all(pool)
    .await
    .expect("evidence by body")
}

/// Public evidence rows anywhere whose body is `evidence_data`.
async fn public_evidence_with_body(pool: &PgPool, evidence_data: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM evidence WHERE content_hash = $1 AND visibility = 'public'",
    )
    .bind(ContentHasher::hash(evidence_data.as_bytes()).as_slice())
    .fetch_one(pool)
    .await
    .expect("public evidence by body")
}

/// `(id, evidence_id)` of the BBAs on `claim` whose source agent is `agent`.
async fn bbas_by(pool: &PgPool, claim: Uuid, agent: Uuid) -> Vec<(Uuid, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT id, evidence_id FROM mass_functions WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(claim)
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("bbas by agent")
}

/// `(relationship, properties)` of every verb-edge `agent -> claim` a
/// submission can write: `AUTHORED` (a creation) or `CORROBORATED` (a
/// re-assertion, ownership spec P4).
async fn verb_edges(pool: &PgPool, agent: Uuid, claim: Uuid) -> Vec<(String, serde_json::Value)> {
    sqlx::query_as(
        "SELECT relationship, properties FROM edges \
          WHERE source_id = $1 AND target_id = $2 \
            AND relationship IN ('AUTHORED', 'CORROBORATED')",
    )
    .bind(agent)
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("verb edges")
}

/// Agent A owns a PUBLIC claim; agent B submits a paraphrase of it, also
/// public. No claims row is written for B; B's evidence lands on A's claim as
/// a writer-owned row of B's group, its BBA is sourced from B, a CORROBORATED
/// edge B -> A's claim (and no AUTHORED one) records the corroboration, and A's truth_value and
/// labels are untouched. The response says the call was deduplicated by the
/// gate and names the evidence row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_paraphrase_corroborates_the_public_claim_it_duplicates(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-a").await;
    let (b, b_home) = fixture::seed_agent_with_group(&pool, "corro-b").await;
    let server = app_server(&pool).await;

    let original = "The aquifer recharges fastest during the spring snowmelt";
    let a_body = submit_as(
        &pool,
        &server,
        a,
        submit(
            original,
            "well logs 2019-2024",
            "public",
            None,
            &["hydrology"],
        ),
    )
    .await;
    let a_claim = parse_uuid_field(&a_body, "claim_id");
    assert_eq!(
        a_body["embedded"], true,
        "fixture: A's claim is embedded: {a_body}"
    );
    let before = claim_state(&pool, a_claim).await;

    let paraphrase = "During the spring snowmelt the aquifer recharges fastest";
    let b_evidence = "independent piezometer readings, spring 2025";
    let b_body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, b_evidence, "public", None, &["b-run-tag"]),
    )
    .await;

    assert_eq!(b_body["claim_id"], a_claim.to_string(), "{b_body}");
    assert_eq!(b_body["deduplicated"]["by"], "novelty_gate", "{b_body}");
    assert!(
        claims_with_content(&pool, paraphrase).await.is_empty(),
        "no claims row is written for the paraphrase"
    );

    let evidence = evidence_with_body(&pool, a_claim, b_evidence).await;
    assert_eq!(
        evidence.len(),
        1,
        "exactly one evidence row from B on A's claim: {evidence:?}"
    );
    let (evidence_id, owner, visibility, writer_owned) = evidence[0].clone();
    assert_eq!(
        (owner, visibility.as_str(), writer_owned),
        (b_home, "public", true),
        "B's evidence is owned by B's group, public, writer-owned (migration 114)"
    );
    assert_eq!(
        b_body["corroboration"]["evidence_id"],
        evidence_id.to_string(),
        "{b_body}"
    );
    assert_eq!(
        b_body["corroboration"]["claim_id"],
        a_claim.to_string(),
        "{b_body}"
    );

    let bbas = bbas_by(&pool, a_claim, b).await;
    assert_eq!(
        bbas.iter().map(|(_, e)| *e).collect::<Vec<_>>(),
        vec![Some(evidence_id)],
        "one BBA sourced from B, keyed on B's evidence"
    );

    let edges = verb_edges(&pool, b, a_claim).await;
    assert_eq!(edges.len(), 1, "one verb-edge B -> A's claim: {edges:?}");
    assert_eq!(
        edges[0].0, "CORROBORATED",
        "an attach re-asserts A's claim; it is not B's authorship: {edges:?}"
    );
    assert_eq!(edges[0].1["corroboration"], true, "{edges:?}");
    assert_eq!(edges[0].1["was_created"], false, "{edges:?}");
    assert_eq!(edges[0].1["novelty_band"], "corroborated", "{edges:?}");
    assert!(
        edges[0].1["distance"].is_number(),
        "the attach records the distance it measured: {edges:?}"
    );

    let after = claim_state(&pool, a_claim).await;
    assert_eq!(
        after.truth_value, before.truth_value,
        "A's truth_value is A's"
    );
    assert_eq!(
        after.labels, before.labels,
        "A's labels are A's: B's label is discarded"
    );
    assert_eq!(after.evidence_rows, before.evidence_rows + 1);
    assert_eq!(after.bba_rows, before.bba_rows + 1);
    let discarded = b_body["deduplicated"]["inputs_discarded"].to_string();
    assert!(discarded.contains("labels"), "{b_body}");
    let applied = b_body["deduplicated"]["inputs_applied"].to_string();
    assert!(applied.contains("evidence_data"), "{b_body}");
}

/// Revoking a source acts on its BBA, not on the claim it shares (backlog
/// 610068df, `docs/conventions/revoke-a-source.md`). Papers A and B state one
/// fact in different words: A's submission creates the claim, B's paraphrase
/// corroborates it. Retracting A's BBA leaves the claim current, B's BBA live
/// and the cached belief equal to B's evidence alone, although A was the
/// first writer.
#[sqlx::test(migrations = "../../migrations")]
async fn revoking_the_first_source_keeps_the_claim_and_the_second_sources_support(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, a_home) = fixture::seed_agent_with_group(&pool, "revoke-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "revoke-b").await;
    let server = app_server(&pool).await;
    let paper_b = "https://doi.org/10.9999/610068df-gate-b";
    let from = |mut params: SubmitClaimParams, url: &str| {
        params.source_url = Some(url.to_string());
        params
    };

    let a_body = submit_as(
        &pool,
        &server,
        a,
        from(
            submit(
                "The alloy softens above four hundred kelvin",
                "paper A, table 2",
                "public",
                None,
                &[],
            ),
            "https://doi.org/10.9999/610068df-gate-a",
        ),
    )
    .await;
    let claim = parse_uuid_field(&a_body, "claim_id");
    let b_body = submit_as(
        &pool,
        &server,
        b,
        from(
            submit(
                "Above four hundred kelvin the alloy softens",
                "paper B, figure 5",
                "public",
                None,
                &[],
            ),
            paper_b,
        ),
    )
    .await;
    assert_eq!(b_body["claim_id"], claim.to_string(), "{b_body}");
    assert_eq!(b_body["deduplicated"]["by"], "novelty_gate", "{b_body}");
    let (bbas_a, bbas_b) = (
        bbas_by(&pool, claim, a).await,
        bbas_by(&pool, claim, b).await,
    );
    assert_eq!((bbas_a.len(), bbas_b.len()), (1, 1), "one BBA per paper");
    let with_both = cached_belief(&pool, claim).await;

    let out = tools::bba_retract::retract_bba(
        &server,
        &viewer(&pool, a).await,
        tools::bba_retract::RetractBbaParams {
            mass_function_id: bbas_a[0].0.to_string(),
            reason: "paper A was withdrawn".to_string(),
        },
        Some(&token(a)),
    )
    .await
    .map(|r| first_text(&r))
    .expect("A retracts its own BBA");
    assert_eq!(out["belief_recomputed"], true, "{out}");
    assert_eq!(out["belief_vacated"], false, "{out}");

    let live: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("live BBAs");
    assert_eq!(live, [bbas_b[0].0], "only B's BBA is live");
    let (current, retired): (bool, Option<String>) =
        sqlx::query_as("SELECT is_current, retired_kind::text FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("claim row");
    assert!(
        current && retired.is_none(),
        "the claim stays current: {current}, {retired:?}"
    );

    // The oracle: B's evidence on a claim of A's that never had A's BBA.
    let control: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ('610068df gate control', $1, 0.5, $2, true, 'public', $3) RETURNING id",
    )
    .bind(ContentHasher::hash(b"610068df gate control").as_slice())
    .bind(a)
    .bind(a_home)
    .fetch_one(&pool)
    .await
    .expect("seed the control");
    tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, b).await,
        epigraph_mcp::types::UpdateWithEvidenceParams {
            submission_id: None,
            canonical_name: None,
            step_index: None,
            claim_id: control.to_string(),
            evidence_type: "empirical".to_string(),
            evidence_data: "paper B, figure 5".to_string(),
            source_url: Some(paper_b.to_string()),
            supports: true,
            strength: 0.8,
            labels: vec![],
        },
        Some(&token(b)),
    )
    .await
    .expect("B's evidence on the control");
    let (left, only_b) = (
        cached_belief(&pool, claim).await,
        cached_belief(&pool, control).await,
    );
    assert!(
        (left - only_b).abs() < 1e-9,
        "left {left}, B alone {only_b}"
    );
    assert!(
        only_b > 0.0 && with_both > only_b + 1e-9,
        "CALIBRATION: each paper moves the belief (both {with_both}, B {only_b})"
    );
}

async fn cached_belief(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT belief FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim row")
        .expect("a cached belief")
}

/// Migration 438's `COR02` guard admits every MCP dedup hit on the
/// application role: `submit_claim`, `memorize` and `batch_submit_claims`,
/// each resubmitting the caller's own content, as an HTTP caller and as the
/// stdio server's own agent. The edge write is best-effort (a refusal is
/// logged and dropped), so the edges themselves are counted.
///
/// Red when the guard does not admit the principal: no CORROBORATED edge lands.
#[sqlx::test(migrations = "../../migrations")]
async fn every_mcp_dedup_hit_writes_its_corroborated_edge_on_the_app_role(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-resubmit").await;
    let server = app_server(&pool).await;
    let stdio = server.server_agent_id().await.expect("server agent");
    let home: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(stdio)
    .fetch_one(&pool)
    .await
    .expect("the server agent's groups");
    assert!(home > 0, "PREMISE: the stdio agent can write");

    for (transport, agent, auth) in [("http", a, Some(token(a))), ("stdio", stdio, None)] {
        for tool in ["submit_claim", "memorize", "batch_submit_claims"] {
            let content = format!("resubmitted verbatim through {tool} over {transport}");
            for attempt in ["first body", "second body"] {
                let v = viewer(&pool, agent).await;
                let out = match tool {
                    "submit_claim" => {
                        let params = submit(&content, attempt, "public", None, &[]);
                        tools::claims::submit_claim(&server, &v, params, auth.as_ref()).await
                    }
                    "memorize" => {
                        let params = MemorizeParams {
                            content: content.clone(),
                            confidence: Some(0.7),
                            tags: None,
                            novelty_threshold: None,
                            visibility: Some("public".to_string()),
                            group_id: None,
                        };
                        tools::memory::memorize(&server, &v, params, auth.as_ref()).await
                    }
                    _ => {
                        let params = serde_json::from_value(serde_json::json!({
                            "claims": [{
                                "content": content,
                                "visibility": "public",
                                "methodology": "direct_observation",
                                "evidence_data": attempt,
                                "evidence_type": "empirical",
                                "confidence": 0.8,
                            }]
                        }))
                        .expect("batch params");
                        tools::batch::batch_submit_claims(&server, &v, params, auth.as_ref()).await
                    }
                };
                out.unwrap_or_else(|e| panic!("{tool} over {transport}: {e:?}"));
            }
            let claims = claims_with_content(&pool, &content).await;
            assert_eq!(claims.len(), 1, "{tool} over {transport}: {claims:?}");
            let mut verbs: Vec<String> = verb_edges(&pool, agent, claims[0].0)
                .await
                .into_iter()
                .map(|(r, _)| r)
                .collect();
            verbs.sort_unstable();
            assert_eq!(
                verbs,
                ["AUTHORED", "CORROBORATED"],
                "{tool} over {transport}: the creation and the resubmit"
            );
        }
    }
}

/// The same through `memorize`: B memorizes a public paraphrase of A's public
/// claim and its memory corroborates A's claim instead of vanishing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_memorized_paraphrase_corroborates_the_public_claim_it_duplicates(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-mem-a").await;
    let (b, b_home) = fixture::seed_agent_with_group(&pool, "corro-mem-b").await;
    let server = app_server(&pool).await;

    let original = "Lichen cover on the north slope doubled after the burn";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "transect survey", "public", None, &[]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, a_claim).await;

    let paraphrase = "After the burn lichen cover on the north slope doubled";
    let out = tools::memory::memorize(
        &server,
        &viewer(&pool, b).await,
        MemorizeParams {
            content: paraphrase.to_string(),
            confidence: Some(0.7),
            tags: Some(vec!["b-memory".to_string()]),
            novelty_threshold: None,
            visibility: Some("public".to_string()),
            group_id: None,
        },
        Some(&token(b)),
    )
    .await
    .expect("memorize");
    let body = first_text(&out);

    assert_eq!(body["claim_id"], a_claim.to_string(), "{body}");
    assert_eq!(body["deduplicated"]["by"], "novelty_gate", "{body}");
    assert!(claims_with_content(&pool, paraphrase).await.is_empty());
    let evidence_id = parse_uuid_field(&body["corroboration"], "evidence_id");
    let (owner, visibility, writer_owned): (Uuid, String, bool) = sqlx::query_as(
        "SELECT owner_group_id, visibility::text, writer_owned FROM evidence \
          WHERE id = $1 AND claim_id = $2",
    )
    .bind(evidence_id)
    .bind(a_claim)
    .fetch_one(&pool)
    .await
    .expect("B's evidence on A's claim");
    assert_eq!(
        (owner, visibility.as_str(), writer_owned),
        (b_home, "public", true)
    );
    assert_eq!(
        bbas_by(&pool, a_claim, b)
            .await
            .iter()
            .map(|(_, e)| *e)
            .collect::<Vec<_>>(),
        vec![Some(evidence_id)]
    );
    let edges = verb_edges(&pool, b, a_claim).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0].0, "CORROBORATED", "{edges:?}");
    assert_eq!(edges[0].1["corroboration"], true, "{edges:?}");

    let after = claim_state(&pool, a_claim).await;
    assert_eq!(after.truth_value, before.truth_value);
    assert_eq!(after.labels, before.labels, "B's tags are not A's labels");
}

/// A's claim sits in a team where B is only a READER. B can read it (so the
/// gate finds it) but may not write it, so B's paraphrase is inserted as B's
/// OWN claim, labelled `near-duplicate`, and nothing of B lands on A's claim.
/// The response names the refusal and the nearest claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_gets_its_own_flagged_claim_and_writes_nothing_on_the_team_claim(pool: PgPool) {
    binary_truth(&pool).await;
    let t = team(&pool, "corro-team").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-writer").await;
    let (b, b_home) = fixture::seed_agent_with_group(&pool, "corro-reader").await;
    add_member(&pool, t, a, "writer").await;
    add_member(&pool, t, b, "reader").await;
    let server = app_server(&pool).await;

    let original = "The pilot reactor reached steady state within forty minutes";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "run sheet 12", "team", Some(t), &[]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, a_claim).await;

    let paraphrase = "Within forty minutes the pilot reactor reached steady state";
    let b_evidence = "reader's own run sheet";
    let body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, b_evidence, "private", None, &[]),
    )
    .await;

    assert_ne!(body["claim_id"], a_claim.to_string(), "{body}");
    assert!(
        body.get("deduplicated").is_none(),
        "an insert, not a dedup: {body}"
    );
    assert_eq!(
        body["corroboration"]["refused"], "claim not writable by caller",
        "{body}"
    );
    assert_eq!(
        body["corroboration"]["nearest_claim_id"],
        a_claim.to_string(),
        "{body}"
    );
    let own = claims_with_content(&pool, paraphrase).await;
    assert_eq!(own.len(), 1, "B's own claim: {own:?}");
    let (own_id, own_owner, own_visibility, own_labels) = own[0].clone();
    assert_eq!(body["claim_id"], own_id.to_string());
    assert_eq!((own_owner, own_visibility.as_str()), (b_home, "group"));
    assert!(
        own_labels.iter().any(|l| l == "near-duplicate"),
        "{own_labels:?}"
    );

    assert_eq!(
        claim_state(&pool, a_claim).await,
        before,
        "nothing of B's on A's claim"
    );
    assert!(evidence_with_body(&pool, a_claim, b_evidence)
        .await
        .is_empty());
    assert!(bbas_by(&pool, a_claim, b).await.is_empty());
    assert!(verb_edges(&pool, b, a_claim).await.is_empty());
}

/// B writes PRIVATELY a paraphrase of A's PUBLIC claim (backlog fef24216). B
/// could attach to the public claim, but its evidence and BBA would then be
/// public and folded into the public cache, carrying a group-private source to
/// every reader. So B's evidence stays in B's scope (its own flagged claim),
/// A's public cached belief is byte-identical, and B's evidence body is on no
/// public row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_paraphrase_never_moves_the_public_claims_cached_belief(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-pub-a").await;
    let (b, b_home) = fixture::seed_agent_with_group(&pool, "corro-priv-b").await;
    let server = app_server(&pool).await;

    let original = "Soil nitrate peaks two weeks after the first irrigation";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "field cores", "public", None, &[]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, a_claim).await;
    assert!(
        before.pignistic_prob.is_some(),
        "fixture: A's public claim carries a cached belief: {before:?}"
    );

    let paraphrase = "Two weeks after the first irrigation soil nitrate peaks";
    let b_evidence = "unpublished group-private lab notebook, page 4";
    let body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, b_evidence, "private", None, &[]),
    )
    .await;

    assert_eq!(
        claim_state(&pool, a_claim).await,
        before,
        "A's public cached belief (belief, plausibility, pignistic_prob) and rows are \
         byte-identical"
    );
    assert!(bbas_by(&pool, a_claim, b).await.is_empty());
    assert!(verb_edges(&pool, b, a_claim).await.is_empty());
    assert_eq!(
        public_evidence_with_body(&pool, b_evidence).await,
        0,
        "B's private evidence body is on no public row"
    );
    assert_eq!(
        body["corroboration"]["nearest_claim_id"],
        a_claim.to_string(),
        "{body}"
    );
    assert!(
        body["corroboration"]["refused"].is_string(),
        "the response names why B did not corroborate: {body}"
    );

    // B's evidence and BBA exist, in B's scope.
    let own = claims_with_content(&pool, paraphrase).await;
    assert_eq!(own.len(), 1, "{own:?}");
    let (own_id, own_owner, own_visibility, own_labels) = own[0].clone();
    assert_eq!((own_owner, own_visibility.as_str()), (b_home, "group"));
    assert!(own_labels.iter().any(|l| l == "near-duplicate"));
    let own_evidence = evidence_with_body(&pool, own_id, b_evidence).await;
    assert_eq!(own_evidence.len(), 1, "{own_evidence:?}");
    assert_eq!(
        (own_evidence[0].1, own_evidence[0].2.as_str()),
        (b_home, "group")
    );
    assert_eq!(bbas_by(&pool, own_id, b).await.len(), 1);
}

/// B, a writer of team T, holds a TEAM claim and then submits a PUBLIC
/// paraphrase of it. The paraphrase is not attached to the team claim (it
/// would vanish from every public reader), so B's public claim is inserted,
/// and it carries NO `near-duplicate` label: that label is on a public row,
/// and would tell every public reader that some claim they cannot read lies
/// within the novelty threshold of this one. The refusal is still named to B.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_paraphrase_of_a_team_claim_is_not_labelled_near_duplicate(pool: PgPool) {
    binary_truth(&pool).await;
    let t = team(&pool, "corro-narrow-team").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "corro-narrow-b").await;
    add_member(&pool, t, b, "writer").await;
    let server = app_server(&pool).await;

    let original = "The team's prototype seal held at nine bar for an hour";
    let team_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            b,
            submit(original, "bench log 7", "team", Some(t), &[]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, team_claim).await;

    let paraphrase = "For an hour the team's prototype seal held at nine bar";
    let body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, "public bench summary", "public", None, &[]),
    )
    .await;

    assert_ne!(body["claim_id"], team_claim.to_string(), "{body}");
    assert_eq!(
        body["corroboration"]["refused"], "claim visibility differs from this write's",
        "{body}"
    );
    let own = claims_with_content(&pool, paraphrase).await;
    assert_eq!(own.len(), 1, "B's own public claim: {own:?}");
    let (_, _, own_visibility, own_labels) = own[0].clone();
    assert_eq!(own_visibility, "public");
    assert!(
        !own_labels.iter().any(|l| l == "near-duplicate"),
        "a public claim must not disclose a team claim's proximity: {own_labels:?}"
    );
    assert_eq!(
        claim_state(&pool, team_claim).await,
        before,
        "nothing written on the team claim"
    );
}

/// A's public claim is a PROMOTED hypothesis, and the `research_validity`
/// frame its evidence is filed on does not exist, so no evidence can be
/// attached to it by anyone. B's public paraphrase is not failed on that fact
/// about a claim B never named: B's own claim is inserted, labelled
/// `near-duplicate` (the match is public), the response names the refusal, and
/// nothing of B lands on A's claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paraphrase_of_a_claim_that_cannot_take_evidence_is_inserted_not_failed(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-promoted-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "corro-promoted-b").await;
    let server = app_server(&pool).await;

    let original = "Raising the anneal temperature halves the defect density";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "wafer batch 3", "public", None, &[]),
        )
        .await,
        "claim_id",
    );
    sqlx::query(
        "UPDATE claims SET properties = coalesce(properties, '{}'::jsonb) \
                || '{\"hypothesis_status\": \"promoted\"}'::jsonb \
          WHERE id = $1",
    )
    .bind(a_claim)
    .execute(&pool)
    .await
    .expect("promote A's claim");
    let research_validity: i64 =
        sqlx::query_scalar("SELECT count(*) FROM frames WHERE name = 'research_validity'")
            .fetch_one(&pool)
            .await
            .expect("frames");
    assert_eq!(
        research_validity, 0,
        "PREMISE: no research_validity frame, so A's claim can take no evidence"
    );
    let before = claim_state(&pool, a_claim).await;

    let paraphrase = "The defect density halves raising the anneal temperature";
    let b_evidence = "independent wafer batch 9";
    let body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, b_evidence, "public", None, &[]),
    )
    .await;

    assert_ne!(body["claim_id"], a_claim.to_string(), "{body}");
    assert_eq!(
        body["corroboration"]["refused"],
        "claim cannot take this evidence: its evidence frame is missing or not binary",
        "{body}"
    );
    assert_eq!(
        body["corroboration"]["nearest_claim_id"],
        a_claim.to_string(),
        "{body}"
    );
    let own = claims_with_content(&pool, paraphrase).await;
    assert_eq!(own.len(), 1, "B's own claim: {own:?}");
    assert!(own[0].3.iter().any(|l| l == "near-duplicate"), "{own:?}");
    assert_eq!(claim_state(&pool, a_claim).await, before);
    assert!(evidence_with_body(&pool, a_claim, b_evidence)
        .await
        .is_empty());
    assert!(verb_edges(&pool, b, a_claim).await.is_empty());
}

/// The corroborations B made of `claim`: its CORROBORATED edges marked
/// `corroboration: true` (B's own creation edge, if any, is AUTHORED and not
/// one). Panics on an AUTHORED edge marked as a corroboration, the pre-P4
/// spelling no writer may still use.
async fn corroboration_edges(pool: &PgPool, agent: Uuid, claim: Uuid) -> usize {
    let edges = verb_edges(pool, agent, claim).await;
    assert!(
        !edges
            .iter()
            .any(|(r, p)| r == "AUTHORED" && p["corroboration"] == true),
        "a corroboration was written as AUTHORED: {edges:?}"
    );
    edges
        .iter()
        .filter(|(r, p)| r == "CORROBORATED" && p["corroboration"] == true)
        .count()
}

/// A and B both WRITE team T; A holds a team claim, and B submits a team
/// paraphrase of it. B corroborates A's claim inside the team: B's evidence and
/// BBA are owned by T, one CORROBORATED edge records it, the cached belief moves,
/// and A's truth_value and labels are A's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_paraphrase_corroborates_the_team_claim_inside_the_team(pool: PgPool) {
    binary_truth(&pool).await;
    let t = team(&pool, "corro-same-team").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-team-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "corro-team-b").await;
    add_member(&pool, t, a, "writer").await;
    add_member(&pool, t, b, "writer").await;
    let server = app_server(&pool).await;

    let original = "The cooling loop drifts two kelvin per shift";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "loop log A", "team", Some(t), &["thermal"]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, a_claim).await;

    let paraphrase = "Per shift the cooling loop drifts two kelvin";
    let b_evidence = "loop log B";
    let body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, b_evidence, "team", Some(t), &["b-tag"]),
    )
    .await;

    assert_eq!(body["claim_id"], a_claim.to_string(), "{body}");
    assert_eq!(body["deduplicated"]["by"], "novelty_gate", "{body}");
    assert!(claims_with_content(&pool, paraphrase).await.is_empty());
    let evidence = evidence_with_body(&pool, a_claim, b_evidence).await;
    assert_eq!(evidence.len(), 1, "{evidence:?}");
    assert_eq!(
        (evidence[0].1, evidence[0].2.as_str()),
        (t, "group"),
        "B's evidence on the team claim is the team's"
    );
    let bba_owner: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT owner_group_id, visibility::text FROM mass_functions \
          WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(a_claim)
    .bind(b)
    .fetch_all(&pool)
    .await
    .expect("B's BBA");
    assert_eq!(bba_owner, vec![(t, "group".to_string())]);
    assert_eq!(corroboration_edges(&pool, b, a_claim).await, 1);

    let after = claim_state(&pool, a_claim).await;
    assert_eq!(after.truth_value, before.truth_value);
    assert_eq!(after.labels, before.labels);
    assert_ne!(
        after.pignistic_prob, before.pignistic_prob,
        "B's corroboration is counted in the team claim's belief"
    );
}

/// A paraphrases its OWN public claim: the re-occurrence corroborates (a new
/// evidence row, BBA and edge, no new claim). A second paraphrase carrying the
/// SAME evidence body writes nothing at all (the group already attached it):
/// the response says so with a null `evidence_id` and a note.
#[sqlx::test(migrations = "../../migrations")]
async fn a_self_paraphrase_corroborates_and_a_repeat_of_its_evidence_writes_nothing(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-self-a").await;
    let server = app_server(&pool).await;

    let original = "The glacier retreated forty meters in the dry summer";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "survey stakes 2023", "public", None, &[]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, a_claim).await;

    let repeat_evidence = "survey stakes 2024";
    let first = submit_as(
        &pool,
        &server,
        a,
        submit(
            "In the dry summer the glacier retreated forty meters",
            repeat_evidence,
            "public",
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(first["claim_id"], a_claim.to_string(), "{first}");
    assert!(
        first["corroboration"]["evidence_id"].is_string(),
        "the self-paraphrase attached its evidence: {first}"
    );
    let once = claim_state(&pool, a_claim).await;
    assert_eq!(once.evidence_rows, before.evidence_rows + 1);
    assert_eq!(once.bba_rows, before.bba_rows + 1);
    assert_eq!(corroboration_edges(&pool, a, a_claim).await, 1);

    let second = submit_as(
        &pool,
        &server,
        a,
        submit(
            "Forty meters the glacier retreated in the dry summer",
            repeat_evidence,
            "public",
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(second["claim_id"], a_claim.to_string(), "{second}");
    assert_eq!(second["deduplicated"]["by"], "novelty_gate", "{second}");
    assert!(
        second["corroboration"]["evidence_id"].is_null(),
        "nothing new was attached: {second}"
    );
    assert!(
        second["corroboration"]["note"].is_string(),
        "the response says why: {second}"
    );
    assert_eq!(
        claim_state(&pool, a_claim).await,
        once,
        "the repeat wrote no evidence, BBA or belief change"
    );
    assert_eq!(
        corroboration_edges(&pool, a, a_claim).await,
        1,
        "and no second edge"
    );
}

/// `batch_submit_claims` reaches the gate through the same submission path:
/// B's batch entry paraphrasing A's public claim corroborates it, and the
/// entry reports the corroboration.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_entry_paraphrase_corroborates_the_public_claim(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-batch-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "corro-batch-b").await;
    let server = app_server(&pool).await;

    let original = "Night-time traffic noise masks the frog chorus";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "acoustic recorder 1", "public", None, &[]),
        )
        .await,
        "claim_id",
    );

    let paraphrase = "The frog chorus masks night-time traffic noise";
    let b_evidence = "acoustic recorder 2";
    let entry: epigraph_mcp::types::BatchClaimEntry = serde_json::from_value(serde_json::json!({
        "content": paraphrase,
        "methodology": "direct_observation",
        "evidence_data": b_evidence,
        "evidence_type": "empirical",
        "confidence": 0.8,
        "visibility": "public",
    }))
    .expect("batch entry");
    let out = tools::batch::batch_submit_claims(
        &server,
        &viewer(&pool, b).await,
        epigraph_mcp::types::BatchSubmitClaimsParams {
            claims: vec![entry],
        },
        Some(&token(b)),
    )
    .await
    .expect("batch_submit_claims");
    let body = first_text(&out);
    let result = &body["results"][0];

    assert_eq!(result["claim_id"], a_claim.to_string(), "{body}");
    assert_eq!(result["deduplicated"]["by"], "novelty_gate", "{body}");
    let evidence = evidence_with_body(&pool, a_claim, b_evidence).await;
    assert_eq!(evidence.len(), 1, "{evidence:?}");
    assert_eq!(
        result["corroboration"]["evidence_id"],
        evidence[0].0.to_string(),
        "{body}"
    );
    assert!(claims_with_content(&pool, paraphrase).await.is_empty());
    assert_eq!(corroboration_edges(&pool, b, a_claim).await, 1);
}

/// The default visibility (B writes exactly one team, so a write naming no
/// visibility lands in that team) next to A's PUBLIC claim. Attaching would
/// publish B's team-scoped memory on A's public claim, so B's memory becomes
/// B's own TEAM claim, tagged `near-duplicate` (the public match is readable
/// by the team), and A's public belief does not move. Before corroboration
/// this call was deduplicated and stored nothing; this pins the change.
#[sqlx::test(migrations = "../../migrations")]
async fn a_default_visibility_memory_next_to_a_public_claim_becomes_its_own_team_claim(
    pool: PgPool,
) {
    binary_truth(&pool).await;
    let t = team(&pool, "corro-default-team").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "corro-default-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "corro-default-b").await;
    add_member(&pool, t, b, "writer").await;
    let server = app_server(&pool).await;

    let original = "Bee visits to the clover fall sharply above thirty degrees";
    let a_claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            a,
            submit(original, "plot counts", "public", None, &[]),
        )
        .await,
        "claim_id",
    );
    let before = claim_state(&pool, a_claim).await;

    let paraphrase = "Above thirty degrees bee visits to the clover fall sharply";
    let out = tools::memory::memorize(
        &server,
        &viewer(&pool, b).await,
        MemorizeParams {
            content: paraphrase.to_string(),
            confidence: Some(0.7),
            tags: None,
            novelty_threshold: None,
            visibility: None,
            group_id: None,
        },
        Some(&token(b)),
    )
    .await
    .expect("memorize");
    let body = first_text(&out);

    assert_ne!(body["claim_id"], a_claim.to_string(), "{body}");
    assert!(body.get("deduplicated").is_none(), "{body}");
    assert_eq!(
        body["corroboration"]["refused"], "claim visibility differs from this write's",
        "{body}"
    );
    let own = claims_with_content(&pool, paraphrase).await;
    assert_eq!(own.len(), 1, "{own:?}");
    let (_, own_owner, own_visibility, own_labels) = own[0].clone();
    assert_eq!((own_owner, own_visibility.as_str()), (t, "group"));
    assert!(
        own_labels.iter().any(|l| l == "near-duplicate"),
        "{own_labels:?}"
    );
    assert_eq!(claim_state(&pool, a_claim).await, before);
    assert_eq!(corroboration_edges(&pool, b, a_claim).await, 0);
}

/// A corroboration COMMITS before the existing claim is read back for the
/// response. When that read fails, the call must still report the attach
/// (backlog 63e7fa8d review): an error, or a refused batch entry, would tell
/// the caller nothing was written although its evidence landed.
///
/// The failure is staged at the commit itself: a deferred trigger moves the
/// claim into a group the caller cannot read, so the evidence and its belief
/// rows land and the read-back that follows finds no claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_read_back_still_reports_the_committed_corroboration(pool: PgPool) {
    binary_truth(&pool).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "readback-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "readback-b").await;
    let hidden = team(&pool, "readback-hidden").await;
    let server = app_server(&pool).await;

    let mut originals = Vec::new();
    for content in [
        "Tidal marshes store carbon faster than upland forests",
        "Granite weathers slowly in arid alpine basins",
        "Migrating cranes rest on shallow braided rivers",
    ] {
        let body = submit_as(
            &pool,
            &server,
            a,
            submit(content, &format!("first: {content}"), "public", None, &[]),
        )
        .await;
        originals.push(parse_uuid_field(&body, "claim_id"));
    }

    for ddl in [
        format!(
            "CREATE FUNCTION test_hide_claim() RETURNS trigger LANGUAGE plpgsql \
             SECURITY DEFINER SET session_replication_role = replica AS $$ BEGIN \
             UPDATE public.claims SET visibility = 'group', owner_group_id = '{hidden}' \
              WHERE id = NEW.claim_id; RETURN NULL; END $$"
        ),
        "CREATE CONSTRAINT TRIGGER test_hide_claim AFTER INSERT ON evidence \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_hide_claim()"
            .to_string(),
    ] {
        sqlx::query(&ddl).execute(&pool).await.expect("stage");
    }

    let evidence = "an independent survey";
    let submitted = submit_as(
        &pool,
        &server,
        b,
        submit(
            "Faster than upland forests tidal marshes store carbon",
            evidence,
            "public",
            None,
            &[],
        ),
    )
    .await;
    let memorized = first_text(
        &tools::memory::memorize(
            &server,
            &viewer(&pool, b).await,
            serde_json::from_value::<MemorizeParams>(serde_json::json!({
                "content": "In arid alpine basins granite weathers slowly",
                "visibility": "public",
            }))
            .expect("params"),
            Some(&token(b)),
        )
        .await
        .expect("the attach committed, so memorize must not fail"),
    );
    let batch = tools::batch::batch_submit_claims(
        &server,
        &viewer(&pool, b).await,
        serde_json::from_value(serde_json::json!({"claims": [{
            "content": "On shallow braided rivers migrating cranes rest",
            "visibility": "public",
            "evidence_data": evidence,
            "evidence_type": "empirical",
        }]}))
        .expect("params"),
        Some(&token(b)),
    )
    .await
    .expect("batch");
    assert_ne!(batch.is_error, Some(true), "the entry's evidence landed");
    let batch = first_text(&batch);
    assert_eq!(batch["submitted"], 1, "{batch}");

    for (claim, body) in originals
        .iter()
        .zip([&submitted, &memorized, &batch["results"][0]])
    {
        assert_eq!(body["claim_id"], claim.to_string(), "{body}");
        assert!(
            body["truth_value"].is_null(),
            "unknown, so not invented (and the read-back did fail): {body}"
        );
        assert_eq!(body["deduplicated"]["by"], "novelty_gate", "{body}");
        let written: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("evidence rows");
        assert_eq!(written.len(), 2, "the corroborating row landed: {body}");
        assert!(
            written
                .iter()
                .any(|id| body["corroboration"]["evidence_id"] == id.to_string()),
            "the response names it: {body}"
        );
    }
}

/// The operated agent of a team's human submits a public paraphrase of the
/// team's PUBLIC claim, holding no membership of its own there. It corroborates
/// (rather than inserting a duplicate), and the evidence and BBA it adds are
/// the team's (migrations 392 and 469, backlog bc68d4f8); the claim's
/// truth_value and labels stay as they were.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agents_paraphrase_corroborates_its_operators_public_team_claim(pool: PgPool) {
    binary_truth(&pool).await;
    let t = team(&pool, "corro-operator-team").await;
    let (human, _) = fixture::seed_human_operator(&pool, "corro-human").await;
    add_member(&pool, t, human, "admin").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "corro-operated").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, b, human)
            .await
            .expect("live link");
    }
    let server = app_server(&pool).await;

    let original = "The dryer vents humid air twice per batch";
    let claim = parse_uuid_field(
        &submit_as(
            &pool,
            &server,
            human,
            submit(original, "dryer log A", "team", Some(t), &["thermal"]),
        )
        .await,
        "claim_id",
    );
    // The owner is kept, as the publicize definers do.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("the publicize setting");
    sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("publish the team claim");
    tx.commit().await.expect("commit");
    let before = claim_state(&pool, claim).await;

    let paraphrase = "Twice per batch the dryer vents humid air";
    let b_evidence = "dryer log B";
    let body = submit_as(
        &pool,
        &server,
        b,
        submit(paraphrase, b_evidence, "public", None, &[]),
    )
    .await;

    assert_eq!(body["claim_id"], claim.to_string(), "{body}");
    assert!(claims_with_content(&pool, paraphrase).await.is_empty());
    let evidence = evidence_with_body(&pool, claim, b_evidence).await;
    assert_eq!(evidence.len(), 1, "{evidence:?}");
    assert_eq!(
        (evidence[0].1, evidence[0].3),
        (t, false),
        "the evidence is the team's: {evidence:?}"
    );
    let bbas: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT owner_group_id, writer_owned FROM mass_functions \
          WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(claim)
    .bind(b)
    .fetch_all(&pool)
    .await
    .expect("the agent's BBA");
    assert_eq!(bbas, vec![(t, false)]);
    let after = claim_state(&pool, claim).await;
    assert_eq!(after.truth_value, before.truth_value);
    assert_eq!(after.labels, before.labels);
}
