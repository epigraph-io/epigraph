#![cfg(feature = "db")]
//! Ruling R-50 (backlog `dae795f8`): epigraph-api has its OWN entity signing
//! key, and the HTTP edge writers attest the edges they INSERT with it, the
//! twins of the MCP writers (R-49). The row carries the attestation digest, the
//! v1 edge signature and `signer_id` = the API's signer agent, and
//! `EdgeSignatureRepository::verify_conn` reports it signed, valid, v1 and
//! matching its row. A dedup hit writes nothing onto the existing row. With no
//! key configured the same writers insert unsigned (the ruling: no fail-closed
//! boot), and the key loader refuses a configured key it cannot use.
//!
//! Families: `POST /api/v1/edges` (symmetric, `if_not_exists` and default
//! arms; the twin of `link_epistemic`), `POST /api/v1/edges/hierarchical`
//! (`link_hierarchical`), `POST /api/v1/claims/:id/relate`, and
//! `POST /api/v1/claims`'s AUTHORED verb-edge (`submit_claim`'s).

use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_crypto::{AgentSigner, SignatureScheme};
use epigraph_db::repos::EdgeSignatureRepository;
use epigraph_db::visibility::Viewer;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

mod common;

async fn pool() -> (String, PgPool) {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    (url, pool)
}

/// The API's own signer agent is software (backlog 9d4673a0), not the
/// `human` the column defaults to; resolving it again finds the same row.
#[tokio::test(flavor = "multi_thread")]
async fn the_api_signer_agent_is_stored_as_software() {
    let (_, pool) = pool().await;
    let signer = AgentSigner::generate();
    for _ in 0..2 {
        let id = edge_signer::resolve_signer_agent(&pool, &signer)
            .await
            .expect("resolve the API signer agent");
        let (kind, key): (String, Vec<u8>) =
            sqlx::query_as("SELECT agent_type::text, public_key FROM agents WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("the signer row");
        assert_eq!(kind, "software_agent");
        assert_eq!(key, signer.public_key());
    }
}

/// A fresh API key and its signer agent, resolved as `bin/server.rs` does.
async fn api_signer(pool: &PgPool) -> (ApiEdgeSigner, Uuid) {
    let signer = AgentSigner::generate();
    let id = edge_signer::resolve_signer_agent(pool, &signer)
        .await
        .expect("resolve the API signer agent");
    (ApiEdgeSigner::new(signer, id), id)
}

async fn spawn_signed(url: &str, signer: ApiEdgeSigner) -> (SocketAddr, oneshot::Sender<()>) {
    let app = epigraph_api::build_app_for_tests_with_edge_signer(url, signer)
        .await
        .expect("app builds");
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

/// The edge carries a verifying v1 attestation by `signer` over its row.
async fn assert_attested(pool: &PgPool, edge: Uuid, signer: Uuid, what: &str) {
    assert_attested_as(pool, Uuid::nil(), edge, signer, what).await;
}

/// [`assert_attested`], read by `reader` (`Uuid::nil()` is the public viewer):
/// an edge on a group-visible claim is readable only by a member.
async fn assert_attested_as(pool: &PgPool, reader: Uuid, edge: Uuid, signer: Uuid, what: &str) {
    let viewer = Viewer::resolve(pool, reader).await.expect("viewer");
    let mut conn = pool.acquire().await.expect("conn");
    let check = EdgeSignatureRepository::verify_conn(&mut conn, &viewer, edge)
        .await
        .expect("verify")
        .unwrap_or_else(|| panic!("{what}: edge {edge} not readable"));
    assert!(
        check.signed && check.signature_valid,
        "{what}: edge {edge}: {check:?}"
    );
    assert_eq!(
        check.signature_scheme,
        Some(SignatureScheme::V1),
        "{what}: {check:?}"
    );
    assert_eq!(check.content_matches, Some(true), "{what}: {check:?}");
    assert_eq!(check.signer_id, Some(signer), "{what}: {check:?}");
}

async fn stored_attestation(pool: &PgPool, edge: Uuid) -> (Option<Vec<u8>>, Option<Uuid>) {
    sqlx::query_as("SELECT signature, signer_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge row")
}

fn id_of(v: &serde_json::Value, key: &str) -> Uuid {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} in {v}"))
        .parse()
        .expect("uuid")
}

async fn post(
    addr: SocketAddr,
    token: &str,
    path: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}{path}"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert!(status.is_success(), "{path}: {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}: {text}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_http_edge_writers_attest_their_edges_with_the_api_key() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["edges:write"]).await;
    let tag = Uuid::new_v4();
    let mut c = Vec::new();
    for i in 0..9 {
        c.push(common::seed_claim(&pool, &format!("R-50 http endpoint {i} {tag}")).await);
    }

    // POST /api/v1/edges/hierarchical, then the same link again (dedup hit).
    let body = serde_json::json!({
        "source_claim_id": c[0], "target_claim_id": c[1], "relationship": "decomposes_to",
    });
    let first = post(addr, &token, "/api/v1/edges/hierarchical", body.clone()).await;
    let h = id_of(&first, "edge_id");
    assert_attested(&pool, h, signer_id, "edges/hierarchical").await;
    let before = stored_attestation(&pool, h).await;
    let again = post(addr, &token, "/api/v1/edges/hierarchical", body).await;
    assert_eq!(id_of(&again, "edge_id"), h);
    assert_eq!(stored_attestation(&pool, h).await, before);

    // POST /api/v1/edges: the symmetric, if_not_exists and default arms.
    for (i, (rel, if_not_exists, props)) in [
        (
            "CONTRADICTS",
            false,
            serde_json::json!({"why": "symmetric arm"}),
        ),
        (
            "elaborates",
            true,
            serde_json::json!({"why": "if_not_exists arm"}),
        ),
        ("supports", false, serde_json::json!({"why": "default arm"})),
    ]
    .into_iter()
    .enumerate()
    {
        let out = post(
            addr,
            &token,
            "/api/v1/edges",
            serde_json::json!({
                "source_id": c[2 + 2 * i], "target_id": c[3 + 2 * i],
                "source_type": "claim", "target_type": "claim",
                "relationship": rel, "properties": props,
                "if_not_exists": if_not_exists,
            }),
        )
        .await;
        let e = id_of(&out, "id");
        assert_attested(&pool, e, signer_id, &format!("edges {rel}")).await;
        // The same link again (the symmetric arm from the reverse direction):
        // a dedup hit returns the edge and writes nothing onto it.
        let before = stored_attestation(&pool, e).await;
        let (s, t) = if rel == "CONTRADICTS" {
            (c[3 + 2 * i], c[2 + 2 * i])
        } else {
            (c[2 + 2 * i], c[3 + 2 * i])
        };
        if rel != "supports" {
            let again = post(
                addr,
                &token,
                "/api/v1/edges",
                serde_json::json!({
                    "source_id": s, "target_id": t,
                    "source_type": "claim", "target_type": "claim",
                    "relationship": rel, "if_not_exists": if_not_exists,
                }),
            )
            .await;
            assert_eq!(id_of(&again, "id"), e, "edges {rel} dedup: {again}");
            assert_eq!(stored_attestation(&pool, e).await, before, "edges {rel}");
        }
    }

    // POST /api/v1/claims/:id/relate: both RELATES_TO edges.
    let out = post(
        addr,
        &token,
        &format!("/api/v1/claims/{}/relate", c[8]),
        serde_json::json!({ "target_claim_id": c[0] }),
    )
    .await;
    let ids = out["edge_ids"].as_array().expect("edge_ids");
    assert_eq!(ids.len(), 2, "{out}");
    for e in ids {
        let e: Uuid = e.as_str().unwrap().parse().unwrap();
        assert_attested(&pool, e, signer_id, "claims/relate").await;
    }
}

/// `POST /api/v1/claims`'s AUTHORED edge (agent -> claim, world-owned): only
/// an INSERT-time attestation can sign it.
#[tokio::test(flavor = "multi_thread")]
async fn create_claim_attests_its_authored_edge() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["claims:write"]).await;
    let author = common::seed_system_agent(&pool).await;
    let out = post(
        addr,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": format!("R-50: an HTTP claim's AUTHORED edge is signed {}", Uuid::new_v4()),
            "agent_id": author,
            // Read back below with the public viewer.
            "visibility": "public",
        }),
    )
    .await;
    let claim = id_of(&out, "id");
    let authored: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE target_id = $1 AND relationship = 'AUTHORED'",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("the AUTHORED edge");
    assert_attested(&pool, authored, signer_id, "claims AUTHORED").await;
    let author_is_not_signer: Option<Uuid> =
        sqlx::query_scalar("SELECT signer_id FROM edges WHERE id = $1")
            .bind(authored)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(
        author_is_not_signer,
        Some(author),
        "the signer is not the author"
    );
}

/// The `(signature, signer_id)` a claim row stores.
async fn stored_claim_signature(pool: &PgPool, claim: Uuid) -> (Option<Vec<u8>>, Option<Uuid>) {
    sqlx::query_as("SELECT signature, signer_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim row")
}

/// `GET /api/v1/claims/:id/verify` as `token`.
async fn verify_claim(addr: SocketAddr, token: &str, claim: Uuid) -> serde_json::Value {
    let resp = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/claims/{claim}/verify"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert!(status.is_success(), "verify {claim}: {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("verify {claim}: {e}: {text}"))
}

/// Backlog 953d5707: the server attests every claim `POST /api/v1/claims`
/// INSERTS with the API's own key, as MCP's `submit_claim` attests with its server key. The row
/// stores a v1 claim signature with `signer_id` = the API's signer agent (not
/// the author), and the HTTP verifier reports it signed and valid. Both
/// insert arms (the default strict one and `if_not_exists`) attest.
///
/// Verified to fail on the pre-953d5707 handler, which stored
/// `(signature, signer_id) = (NULL, NULL)` for every HTTP claim.
#[tokio::test(flavor = "multi_thread")]
async fn create_claim_attests_the_claim_row_with_the_api_key() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let (token, client) =
        common::test_bearer_token_with_seeded_client(&pool, &["claims:write", "claims:read"]).await;
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(&pool)
        .await
        .expect("the client's agent");
    let tag = Uuid::new_v4();

    let strict = post(
        addr,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": format!("953d5707: an HTTP claim is server-attested {tag}"),
            "agent_id": author,
            "visibility": "public",
        }),
    )
    .await;
    let if_absent = post(
        addr,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": format!("953d5707: an if_not_exists HTTP claim is attested {tag}"),
            "agent_id": author,
            "if_not_exists": true,
            "visibility": "public",
        }),
    )
    .await;
    assert_eq!(
        if_absent["was_created"],
        serde_json::json!(true),
        "{if_absent}"
    );
    for (what, claim) in [
        ("strict", id_of(&strict, "id")),
        ("if_not_exists", id_of(&if_absent, "id")),
    ] {
        let (sig, signer) = stored_claim_signature(&pool, claim).await;
        assert_eq!(
            sig.as_ref().map(Vec::len),
            Some(64),
            "{what}: the row stores a signature"
        );
        assert_eq!(signer, Some(signer_id), "{what}: the API's agent signs");
        assert_ne!(signer, Some(author), "{what}: the signer is not the author");
        let v = verify_claim(addr, &token, claim).await;
        assert_eq!(v["signed"], serde_json::json!(true), "{what}: {v}");
        assert_eq!(v["signature_valid"], serde_json::json!(true), "{what}: {v}");
        assert_eq!(
            v["signature_scheme"],
            serde_json::json!("v1"),
            "{what}: {v}"
        );
    }
}

/// Backlog 953d5707: an `if_not_exists` dedup hit returns the matched row as
/// it is. A claim first written unsigned (by a server with no key) stays
/// unsigned when a keyed server matches it: the API attests only a row it
/// INSERTED, never another write's assertion.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_dedup_hit_is_not_attested_after_the_fact() {
    let (url, pool) = pool().await;
    let (unsigned_addr, _a) = common::spawn_app(&url).await;
    let (signer, _) = api_signer(&pool).await;
    let (signed_addr, _b) = spawn_signed(&url, signer).await;
    let (token, client) =
        common::test_bearer_token_with_seeded_client(&pool, &["claims:write"]).await;
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(&pool)
        .await
        .expect("the client's agent");
    let body = serde_json::json!({
        "content": format!("953d5707: a matched row keeps its signature state {}", Uuid::new_v4()),
        "agent_id": author,
        "if_not_exists": true,
        "visibility": "public",
    });
    let first = post(unsigned_addr, &token, "/api/v1/claims", body.clone()).await;
    let claim = id_of(&first, "id");
    assert_eq!(
        stored_claim_signature(&pool, claim).await,
        (None, None),
        "CALIBRATION: written by a server with no key"
    );
    let again = post(signed_addr, &token, "/api/v1/claims", body).await;
    // `was_created` is omitted when false.
    assert_ne!(again["was_created"], serde_json::json!(true), "{again}");
    assert_eq!(id_of(&again, "id"), claim);
    assert_eq!(stored_claim_signature(&pool, claim).await, (None, None));
}

/// The `AUTHORED` edges from `author` to `claim`.
async fn authored_edges(pool: &PgPool, author: Uuid, claim: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'AUTHORED' ORDER BY created_at, id",
    )
    .bind(author)
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("AUTHORED edges")
}

/// Every `CORROBORATED` edge `author -> claim`, oldest first.
async fn corroborated_edges(pool: &PgPool, author: Uuid, claim: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'CORROBORATED' AND properties->>'was_created' = 'false' \
          ORDER BY created_at, id",
    )
    .bind(author)
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("CORROBORATED edges")
}

/// Backlog 4952d77a, as ownership spec P4 restates it: an `if_not_exists`
/// resubmission over HTTP by the matched claim's AUTHOR re-asserts the claim
/// and adds one `CORROBORATED` edge (`was_created: false`), attested by the
/// API key, as MCP's `submit_claim` records a dedup hit; it adds no second
/// `AUTHORED` edge. A resubmission naming that author by a caller who is NOT
/// it adds neither.
///
/// The first write is PRIVATE and the resubmit asks for PUBLIC. This
/// harness's pool bypasses row security, so the stamped write of the dedup
/// arm is pinned on the application role instead
/// (`claim_routes_bind_the_caller.rs`,
/// `an_authors_resubmit_adds_corroborated_not_authored_on_the_app_role`).
///
/// Verified to fail on the pre-P4 handler (the resubmit wrote `AUTHORED`):
/// the AUTHORED count after the author's resubmit is 2 and no CORROBORATED
/// edge exists. With the dedup arm admitting any caller (no author check),
/// the non-author's resubmit adds an edge.
#[tokio::test(flavor = "multi_thread")]
async fn an_authors_http_resubmit_adds_one_attested_corroborated_edge() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let (token, client) =
        common::test_bearer_token_with_seeded_client(&pool, &["claims:write"]).await;
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(&pool)
        .await
        .expect("the client's agent");
    let content = format!(
        "4952d77a: a resubmit over HTTP is an authorship event {}",
        Uuid::new_v4()
    );

    let first = post(
        addr,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": content, "agent_id": author, "if_not_exists": true,
            "visibility": "private",
        }),
    )
    .await;
    assert_eq!(first["was_created"], serde_json::json!(true), "{first}");
    let claim = id_of(&first, "id");
    let before = authored_edges(&pool, author, claim).await;
    assert_eq!(before.len(), 1, "CALIBRATION: the create's AUTHORED edge");

    let second = post(
        addr,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": content, "agent_id": author, "if_not_exists": true,
            "visibility": "public",
        }),
    )
    .await;
    // `was_created: false` is omitted from the body (`skip_serializing_if`).
    assert!(second.get("was_created").is_none(), "a dedup hit: {second}");
    assert_eq!(
        id_of(&second, "id"),
        claim,
        "the resubmit matched the claim"
    );
    assert_eq!(
        authored_edges(&pool, author, claim).await,
        before,
        "a resubmit is not authorship: no second AUTHORED edge"
    );
    let added = corroborated_edges(&pool, author, claim).await;
    assert_eq!(
        added.len(),
        1,
        "the author's resubmit adds exactly one CORROBORATED edge: {added:?}"
    );
    // Read as the author: the matched claim is private, and so is its edge.
    assert_attested_as(&pool, author, added[0], signer_id, "resubmit CORROBORATED").await;

    // Another caller resubmits the author's content naming the author: a
    // dedup hit on a claim it did not author, so no edge at all. A PUBLIC
    // claim of the author's, so that caller can see (and match) the row.
    let public_content = format!(
        "4952d77a: a public claim another caller resubmits {}",
        Uuid::new_v4()
    );
    let public_body = serde_json::json!({
        "content": public_content, "agent_id": author, "if_not_exists": true,
        "visibility": "public",
    });
    let created = post(addr, &token, "/api/v1/claims", public_body.clone()).await;
    let public_claim = id_of(&created, "id");
    assert_eq!(
        authored_edges(&pool, author, public_claim).await.len(),
        1,
        "CALIBRATION: the public create's AUTHORED edge"
    );
    let (stranger, _) =
        common::test_bearer_token_with_seeded_client(&pool, &["claims:write"]).await;
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/claims"))
        .bearer_auth(&stranger)
        .json(&public_body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert!(
        status.is_success(),
        "CALIBRATION: the stranger's resubmit is answered (a dedup hit): {status} {text}"
    );
    let third: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert!(third.get("was_created").is_none(), "a dedup hit: {third}");
    assert_eq!(
        id_of(&third, "id"),
        public_claim,
        "the stranger's resubmit matched it"
    );
    let edges_to_claim: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE target_id = $1 \
            AND relationship IN ('AUTHORED', 'CORROBORATED')",
    )
    .bind(public_claim)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        edges_to_claim, 1,
        "a non-author's resubmit writes no AUTHORED or CORROBORATED edge, from anyone"
    );

    // The PUBLIC arm: the author resubmits its public claim, public. One
    // attested CORROBORATED edge, still no second AUTHORED.
    let fourth = post(addr, &token, "/api/v1/claims", public_body).await;
    assert!(fourth.get("was_created").is_none(), "a dedup hit: {fourth}");
    assert_eq!(id_of(&fourth, "id"), public_claim, "{fourth}");
    assert_eq!(
        authored_edges(&pool, author, public_claim).await.len(),
        1,
        "the public resubmit adds no AUTHORED edge"
    );
    let public_added = corroborated_edges(&pool, author, public_claim).await;
    assert_eq!(public_added.len(), 1, "{public_added:?}");
    assert_attested_as(
        &pool,
        author,
        public_added[0],
        signer_id,
        "public resubmit CORROBORATED",
    )
    .await;
}

/// Control: with no key configured (every other fixture, and a server with
/// `EPIGRAPH_API_SIGNING_KEY_FILE` unset) the same writer inserts unsigned.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_key_the_http_writers_insert_unsigned() {
    let (url, pool) = pool().await;
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["edges:write"]).await;
    let tag = Uuid::new_v4();
    let a = common::seed_claim(&pool, &format!("R-50 unsigned a {tag}")).await;
    let b = common::seed_claim(&pool, &format!("R-50 unsigned b {tag}")).await;
    let out = post(
        addr,
        &token,
        "/api/v1/edges/hierarchical",
        serde_json::json!({"source_claim_id": a, "target_claim_id": b, "relationship": "decomposes_to"}),
    )
    .await;
    assert_eq!(
        stored_attestation(&pool, id_of(&out, "edge_id")).await,
        (None, None)
    );

    // Backlog 953d5707: the claim writer, too.
    let (token, _) = common::test_bearer_token_with_seeded_client(&pool, &["claims:write"]).await;
    let author = common::seed_system_agent(&pool).await;
    let out = post(
        addr,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": format!("953d5707: unsigned with no key {tag}"),
            "agent_id": author,
            "visibility": "public",
        }),
    )
    .await;
    assert_eq!(
        stored_claim_signature(&pool, id_of(&out, "id")).await,
        (None, None)
    );
}

/// The key loader: unset is `None` (unsigned, logged once at boot); a file
/// that is not a 32-byte hex key and an unreadable path are refused; a key
/// registered in `agent_keys` resolves only as an ACTIVE `signing` key, to
/// that agent (rotation: no code change); an unregistered key gets its own
/// signer agent named `epigraph-api-signer`.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_loader_admits_only_a_usable_key() {
    let (_url, pool) = pool().await;
    assert!(edge_signer::load(&pool, None).await.unwrap().is_none());
    assert!(edge_signer::load(&pool, Some("  "))
        .await
        .unwrap()
        .is_none());

    let dir = std::env::temp_dir().join(format!("r50-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.key");
    std::fs::write(&bad, "not a key").unwrap();
    let err = edge_signer::load(&pool, Some(bad.to_str().unwrap()))
        .await
        .expect_err("malformed key file");
    assert!(err.contains("not a hex-encoded"), "{err}");
    let err = edge_signer::load(&pool, Some(dir.join("absent.key").to_str().unwrap()))
        .await
        .expect_err("unreadable key file");
    assert!(err.contains("cannot read the key file"), "{err}");

    // An unregistered key: a new signer agent carrying its public key.
    let fresh = AgentSigner::generate();
    let file = dir.join("fresh.key");
    std::fs::write(&file, format!("{}\n", hex::encode(fresh.secret_key()))).unwrap();
    let loaded = edge_signer::load(&pool, Some(file.to_str().unwrap()))
        .await
        .expect("loads")
        .expect("configured");
    let (pk, name): (Vec<u8>, Option<String>) =
        sqlx::query_as("SELECT public_key, display_name FROM agents WHERE id = $1")
            .bind(loaded.signer_id())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(pk, fresh.public_key().to_vec());
    assert_eq!(name.as_deref(), Some(edge_signer::SIGNER_DISPLAY_NAME));
    // Loaded twice, the same agent.
    let again = edge_signer::load(&pool, Some(file.to_str().unwrap()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.signer_id(), loaded.signer_id());

    // A registered signing key resolves to its agent while ACTIVE, and is
    // refused once revoked.
    let owner = common::seed_system_agent(&pool).await;
    let rotated_in = AgentSigner::generate();
    let row_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agent_keys (id, agent_id, public_key, key_type, status, valid_from) \
         VALUES ($1, $2, $3, 'signing', 'active', now() - interval '1 minute')",
    )
    .bind(row_id)
    .bind(owner)
    .bind(rotated_in.public_key().as_slice())
    .execute(&pool)
    .await
    .expect("register the signing key (test superuser)");
    assert_eq!(
        edge_signer::resolve_signer_agent(&pool, &rotated_in)
            .await
            .expect("an active signing key resolves"),
        owner
    );
    sqlx::query("UPDATE agent_keys SET status = 'revoked' WHERE id = $1")
        .bind(row_id)
        .execute(&pool)
        .await
        .unwrap();
    let err = edge_signer::resolve_signer_agent(&pool, &rotated_in)
        .await
        .expect_err("a revoked key is refused");
    assert!(
        err.contains("not an active, in-window signing key"),
        "{err}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Backlog 06a50a30, the one admission rule at boot: only an ATTESTED row
/// (`signing`, `identity-legacy`) is a recorded lifecycle of a key. A row of an
/// application-insertable type (`encryption`) carrying the API key's public
/// bytes, which any application session can plant (the boot log prints the
/// public key), is ignored as the verifiers ignore it: it neither refuses the
/// key at boot nor names its signer.
#[tokio::test(flavor = "multi_thread")]
async fn a_non_attested_row_carrying_the_key_does_not_block_the_loader() {
    let (_url, pool) = pool().await;
    let key = AgentSigner::generate();
    let planter = common::seed_system_agent(&pool).await;
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from) \
         VALUES ($1, $2, 'encryption', 'active', now() - interval '1 minute')",
    )
    .bind(planter)
    .bind(key.public_key().as_slice())
    .execute(&pool)
    .await
    .expect("plant a non-attested row");
    let resolved = edge_signer::resolve_signer_agent(&pool, &key)
        .await
        .expect("a non-attested row must not refuse the key");
    assert_ne!(resolved, planter, "the planted row named the signer");
    let pk: Vec<u8> = sqlx::query_scalar("SELECT public_key FROM agents WHERE id = $1")
        .bind(resolved)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pk, key.public_key().to_vec());
}

fn key_file(dir: &std::path::Path, name: &str, key: &AgentSigner) -> String {
    let file = dir.join(name);
    std::fs::write(&file, format!("{}\n", hex::encode(key.secret_key()))).unwrap();
    file.to_str().unwrap().to_string()
}

/// R-50's boot clauses, through the decision `bin/server.rs` logs and acts on
/// (`edge_signer::boot` only logs it and exits on `Err`): UNSET is no signer
/// and exactly the one "unsigned" warning; a malformed file is a refusal; a
/// fresh key registers a signer agent and WARNS that it did (an unplanned
/// rotation would mint a second signer); the same key again resolves to that
/// dedicated agent with no warning; a key that is ANOTHER agent's public key
/// (the shape of the MCP server's key reused) is REFUSED as not a dedicated
/// signer (the API has a SEPARATE signer agent; backlog d03c7e78), and
/// starts, signing as that agent, only under
/// `EPIGRAPH_API_ALLOW_BORROWED_SIGNER=1`, with a warning that names the
/// override.
#[tokio::test(flavor = "multi_thread")]
async fn the_boot_decision_says_what_it_logs() {
    use edge_signer::BorrowedSigner::{Allow, Refuse};
    let (_url, pool) = pool().await;
    let unset = edge_signer::decide(&pool, None, None, Refuse)
        .await
        .expect("unset");
    assert!(unset.signer.is_none());
    assert_eq!(
        unset.warnings,
        vec![edge_signer::UNSIGNED_AT_BOOT.to_string()]
    );
    // A named signer with no key checks nothing, and the log says so.
    for blank in [None, Some("  ")] {
        let ignored = edge_signer::decide(&pool, blank, Some(Uuid::new_v4()), Refuse)
            .await
            .expect("no key still boots");
        assert!(ignored.signer.is_none());
        assert_eq!(
            ignored.warnings,
            vec![
                edge_signer::UNSIGNED_AT_BOOT.to_string(),
                edge_signer::SIGNER_NAME_IGNORED.to_string()
            ]
        );
    }

    let dir = std::env::temp_dir().join(format!("r50-boot-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.key");
    std::fs::write(&bad, "11".repeat(31)).unwrap();
    let err = edge_signer::decide(&pool, Some(bad.to_str().unwrap()), None, Allow)
        .await
        .expect_err("a malformed key file refuses to start, override or not");
    assert!(err.contains("31 bytes"), "{err}");

    let fresh = AgentSigner::generate();
    let path = key_file(&dir, "fresh.key", &fresh);
    let first = edge_signer::decide(&pool, Some(&path), None, Refuse)
        .await
        .expect("fresh");
    let signer_id = first.signer.as_ref().expect("configured").signer_id();
    assert_eq!(first.warnings.len(), 1, "{:?}", first.warnings);
    assert!(
        first.warnings[0].contains(edge_signer::REGISTERED_A_SIGNER)
            && first.warnings[0].contains(&signer_id.to_string()),
        "{:?}",
        first.warnings
    );
    let again = edge_signer::decide(&pool, Some(&path), None, Refuse)
        .await
        .expect("a dedicated signer starts with no override");
    assert_eq!(again.signer.expect("configured").signer_id(), signer_id);
    assert!(again.warnings.is_empty(), "{:?}", again.warnings);
    // The override changes nothing for a dedicated signer.
    let allowed = edge_signer::decide(&pool, Some(&path), None, Allow)
        .await
        .expect("again, under the override");
    assert_eq!(allowed.signer.expect("configured").signer_id(), signer_id);
    assert!(allowed.warnings.is_empty(), "{:?}", allowed.warnings);

    // Another agent's key: its agents.public_key, under another name.
    let reused = AgentSigner::generate();
    let other = epigraph_db::AgentRepository::create(
        &pool,
        &epigraph_core::Agent::new(reused.public_key(), Some("epigraph-mcp".to_string())),
    )
    .await
    .expect("another agent")
    .id
    .as_uuid();
    let path = key_file(&dir, "reused.key", &reused);
    let refused = edge_signer::decide(&pool, Some(&path), None, Refuse)
        .await
        .expect_err("a borrowed key refuses to start without the override");
    assert!(
        refused.contains(edge_signer::NOT_A_DEDICATED_SIGNER)
            && refused.contains(&other.to_string())
            && refused.contains(edge_signer::ENV_ALLOW_BORROWED_SIGNER),
        "{refused}"
    );
    // The refusal registered no signer agent of its own.
    let signers: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE public_key = $1")
        .bind(reused.public_key().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(signers, 1, "the refusal minted an agent");
    let d = edge_signer::decide(&pool, Some(&path), None, Allow)
        .await
        .expect("a borrowed key starts under the override");
    assert_eq!(d.signer.expect("configured").signer_id(), other);
    assert_eq!(d.warnings.len(), 1, "{:?}", d.warnings);
    assert!(
        d.warnings[0].contains(edge_signer::NOT_A_DEDICATED_SIGNER)
            && d.warnings[0].contains(&other.to_string())
            && d.warnings[0].contains(edge_signer::BORROWED_SIGNER_ALLOWED),
        "{:?}",
        d.warnings
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The second borrowed shape (backlog d03c7e78): a key that is an agent's
/// active `signing` ROW, which the API's own provisioned signer and another
/// server's signer both have. `EPIGRAPH_API_SIGNER_AGENT_ID` says which agent
/// is the API's: a key of any other agent is refused (or, under the override,
/// starts with the override's warning), even one named `epigraph-api-signer`;
/// the named agent's starts with no warning, whatever it is called; and a key
/// no agent has is refused without registering one. With no agent named, the
/// row starts and WARNS that nothing confirms it, unless its agent carries the
/// API signer's name (the documented rotation).
#[tokio::test(flavor = "multi_thread")]
async fn the_named_signer_agent_decides_whose_signing_row_boots() {
    use edge_signer::BorrowedSigner::{Allow, Refuse};
    let (_url, pool) = pool().await;
    let dir = std::env::temp_dir().join(format!("d03c-boot-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    // An agent with an identity key and a separate active signing row.
    let provision = |name: &'static str| {
        let (pool, dir) = (pool.clone(), dir.clone());
        async move {
            let agent = epigraph_db::AgentRepository::create(
                &pool,
                &epigraph_core::Agent::new(
                    AgentSigner::generate().public_key(),
                    Some(name.to_string()),
                ),
            )
            .await
            .expect("agent")
            .id
            .as_uuid();
            let key = AgentSigner::generate();
            sqlx::query(
                "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from) \
                 VALUES ($1, $2, 'signing', 'active', now() - interval '1 minute')",
            )
            .bind(agent)
            .bind(key.public_key().as_slice())
            .execute(&pool)
            .await
            .expect("signing row (test superuser)");
            (agent, key_file(&dir, &format!("{agent}.key"), &key))
        }
    };
    let (mcp, mcp_key) = provision("epigraph-mcp").await;
    let (api, api_key) = provision("our-api").await;
    let (rotated, rotated_key) = provision(edge_signer::SIGNER_DISPLAY_NAME).await;

    // Step 2's shape too: a key that is an agent's `agents.public_key`, of an
    // agent registered under the API signer's own name.
    let registered = AgentSigner::generate();
    let registered_key = key_file(&dir, "registered.key", &registered);
    let registered = edge_signer::resolve_signer_agent(&pool, &registered)
        .await
        .expect("registers a dedicated signer");

    for (other, key) in [
        (mcp, &mcp_key),
        (rotated, &rotated_key),
        (registered, &registered_key),
    ] {
        let refused = edge_signer::decide(&pool, Some(key), Some(api), Refuse)
            .await
            .expect_err("another agent's key is a borrowed key");
        assert!(
            !refused.contains(edge_signer::NOT_A_DEDICATED_SIGNER),
            "says a dedicated signer is not one: {refused}"
        );
        for part in [
            edge_signer::NOT_THE_NAMED_SIGNER,
            edge_signer::ENV_SIGNER_AGENT_ID,
            edge_signer::ENV_ALLOW_BORROWED_SIGNER,
            &other.to_string(),
            &api.to_string(),
        ] {
            assert!(refused.contains(part), "{part:?} not in {refused}");
        }
    }
    let d = edge_signer::decide(&pool, Some(&mcp_key), Some(api), Allow)
        .await
        .expect("the override starts it");
    assert_eq!(d.signer.expect("configured").signer_id(), mcp);
    assert_eq!(d.warnings.len(), 1, "{:?}", d.warnings);
    assert!(
        d.warnings[0].contains(edge_signer::BORROWED_SIGNER_ALLOWED),
        "{:?}",
        d.warnings
    );

    let own = edge_signer::decide(&pool, Some(&api_key), Some(api), Refuse)
        .await
        .expect("the named signer's own row boots");
    assert_eq!(own.signer.expect("configured").signer_id(), api);
    assert!(own.warnings.is_empty(), "{:?}", own.warnings);

    // An unknown key under a named signer mints no agent, override or not.
    let unknown = AgentSigner::generate();
    let unknown_key = key_file(&dir, "unknown.key", &unknown);
    for borrowed in [Refuse, Allow] {
        let err = edge_signer::decide(&pool, Some(&unknown_key), Some(api), borrowed)
            .await
            .expect_err("a key no agent has is not the named signer's");
        assert!(err.contains(edge_signer::KEY_NOT_REGISTERED), "{err}");
    }
    let minted: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE public_key = $1")
        .bind(unknown.public_key().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(minted, 0, "the refusal minted an agent");

    // Nobody named: the row boots, and says that nothing confirms it.
    let unnamed = edge_signer::decide(&pool, Some(&mcp_key), None, Refuse)
        .await
        .expect("an unconfirmed signing row still boots");
    assert_eq!(unnamed.warnings.len(), 1, "{:?}", unnamed.warnings);
    assert!(
        unnamed.warnings[0].contains(edge_signer::SIGNER_NOT_CONFIRMED)
            && unnamed.warnings[0].contains(&mcp.to_string()),
        "{:?}",
        unnamed.warnings
    );
    let quiet = edge_signer::decide(&pool, Some(&rotated_key), None, Refuse)
        .await
        .expect("the rotated-in key of the API signer boots");
    assert_eq!(quiet.signer.expect("configured").signer_id(), rotated);
    assert!(quiet.warnings.is_empty(), "{:?}", quiet.warnings);
    std::fs::remove_dir_all(&dir).ok();
}

/// A key carried by an attested `signing` row resolves only while that row is
/// ACTIVE and inside its window, and only for exactly one agent: a rotated row
/// (even with its window still open), an expired row, a row whose window
/// opens tomorrow, and an active row held by two agents are all refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_loader_refuses_every_inadmissible_signing_row() {
    let (_url, pool) = pool().await;
    let row = |pool: PgPool,
               agent: Uuid,
               key: [u8; 32],
               status: &'static str,
               from: &'static str,
               until: Option<&'static str>| async move {
        sqlx::query(&format!(
            "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from, valid_until) \
             VALUES ($1, $2, 'signing', $3, now() + interval '{from}', {})",
            until.map_or("NULL".to_string(), |u| format!("now() + interval '{u}'"))
        ))
        .bind(agent)
        .bind(key.as_slice())
        .bind(status)
        .execute(&pool)
        .await
        .expect("seed a signing row (test superuser)");
    };
    for (status, from, until, what) in [
        (
            "rotated",
            "-1 day",
            Some("1 day"),
            "a rotated row with an open window",
        ),
        ("rotated", "-2 days", Some("-1 day"), "a rotated row"),
        ("expired", "-2 days", Some("-1 day"), "an expired row"),
        (
            "active",
            "1 day",
            None,
            "an active row whose window opens tomorrow",
        ),
    ] {
        let key = AgentSigner::generate();
        let owner = common::seed_system_agent(&pool).await;
        row(pool.clone(), owner, key.public_key(), status, from, until).await;
        let err = edge_signer::resolve_signer_agent(&pool, &key)
            .await
            .expect_err(what);
        assert!(
            err.contains("not an active, in-window signing key"),
            "{what}: {err}"
        );
    }

    let shared = AgentSigner::generate();
    for _ in 0..2 {
        let owner = common::seed_system_agent(&pool).await;
        row(
            pool.clone(),
            owner,
            shared.public_key(),
            "active",
            "-1 minute",
            None,
        )
        .await;
    }
    let err = edge_signer::resolve_signer_agent(&pool, &shared)
        .await
        .expect_err("an active signing key of two agents");
    assert!(err.contains("of 2 agents"), "{err}");
}

/// The ids of `claim`'s edges with `relationship` (either endpoint).
async fn edges_of(pool: &PgPool, endpoint: Uuid, relationship: &str) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE (source_id = $1 OR target_id = $1) AND relationship = $2",
    )
    .bind(endpoint)
    .bind(relationship)
    .fetch_all(pool)
    .await
    .expect("edges")
}

/// `POST /api/v1/submit/packet` (the HTTP twin of `submit_claim`):
/// `persist_packet`'s five structural edges, on its stamped claim-write
/// transaction.
#[tokio::test(flavor = "multi_thread")]
async fn submit_packet_attests_its_structural_edges() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let author = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["claims:write"], author);
    let content = format!(
        "R-50: a packet's structural edges are signed {}",
        Uuid::new_v4()
    );
    let evidence = format!("evidence for {content}");
    let evidence_hash = epigraph_crypto::ContentHasher::to_hex(
        &epigraph_crypto::ContentHasher::hash(evidence.as_bytes()),
    );
    let out = post(
        addr,
        &token,
        "/api/v1/submit/packet",
        serde_json::json!({
            "claim": { "content": content, "initial_truth": 0.7, "agent_id": author },
            "evidence": [{
                "content_hash": evidence_hash,
                "evidence_type": {
                    "type": "observation", "observed_at": chrono::Utc::now(),
                    "method": "test", "location": null
                },
                "raw_content": evidence,
                "signature": null
            }],
            "reasoning_trace": {
                "methodology": "deductive",
                "inputs": [{"type": "evidence", "index": 0}],
                "confidence": 0.7, "explanation": "test", "signature": null
            },
            // Read back below with the public viewer.
            "visibility": "public",
            "signature": "0".repeat(128)
        }),
    )
    .await;
    let claim = id_of(&out, "claim_id");
    // `supports` in its canonical stored spelling (migration 175,
    // `epigraph_core::edge::relationships::canonical_relationship`).
    for rel in ["AUTHORED", "HAS_TRACE", "TRACES", "supports"] {
        let edges = edges_of(&pool, claim, rel).await;
        assert_eq!(edges.len(), 1, "{rel}: {edges:?} ({out})");
        assert_attested(&pool, edges[0], signer_id, &format!("packet {rel}")).await;
    }
    let uses: Vec<Uuid> = sqlx::query_scalar(
        "SELECT e.id FROM edges e JOIN reasoning_traces t ON t.id = e.source_id \
          WHERE t.claim_id = $1 AND e.relationship = 'USES_EVIDENCE'",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("USES_EVIDENCE");
    assert_eq!(uses.len(), 1, "{uses:?}");
    assert_attested(&pool, uses[0], signer_id, "packet USES_EVIDENCE").await;
}

/// A packet for `author` stating `content`, with no evidence.
fn bare_packet(author: Uuid, content: &str) -> serde_json::Value {
    serde_json::json!({
        "claim": { "content": content, "initial_truth": 0.5, "agent_id": author },
        "evidence": [],
        "reasoning_trace": {
            "methodology": "deductive", "inputs": [],
            "confidence": 0.5, "explanation": "test", "signature": null
        },
        "visibility": "public",
        "signature": "0".repeat(128)
    })
}

/// Backlog 953d5707: `POST /api/v1/submit/packet` attests the claim row it
/// INSERTS with the API's own key, under the API's signer agent and not the
/// packet's author, and the HTTP verifier reports it signed and valid.
#[tokio::test(flavor = "multi_thread")]
async fn submit_packet_attests_its_claim_row() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let author = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["claims:write", "claims:read"], author);
    let content = format!("953d5707: a packet's claim is attested {}", Uuid::new_v4());
    let out = post(
        addr,
        &token,
        "/api/v1/submit/packet",
        bare_packet(author, &content),
    )
    .await;
    let claim = id_of(&out, "claim_id");
    let (sig, signer) = stored_claim_signature(&pool, claim).await;
    assert_eq!(sig.map(|s| s.len()), Some(64), "the row stores a signature");
    assert_eq!(signer, Some(signer_id), "the API's agent signs");
    assert_ne!(signer, Some(author), "the signer is not the author");
    let v = verify_claim(addr, &token, claim).await;
    assert_eq!(v["signed"], serde_json::json!(true), "{v}");
    assert_eq!(v["signature_valid"], serde_json::json!(true), "{v}");
    assert_eq!(v["signature_scheme"], serde_json::json!("v1"), "{v}");
}

/// A duplicate packet returns the row an earlier write inserted and signs
/// nothing onto it: written with no key, it stays unsigned when a keyed
/// server matches it.
#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_packet_is_not_attested_after_the_fact() {
    let (url, pool) = pool().await;
    let (unsigned_addr, _a) = common::spawn_app(&url).await;
    let (signer, _) = api_signer(&pool).await;
    let (signed_addr, _b) = spawn_signed(&url, signer).await;
    let author = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["claims:write"], author);
    let content = format!("953d5707: a matched packet row {}", Uuid::new_v4());
    let path = "/api/v1/submit/packet";
    let first = post(unsigned_addr, &token, path, bare_packet(author, &content)).await;
    let claim = id_of(&first, "claim_id");
    assert_eq!(
        stored_claim_signature(&pool, claim).await,
        (None, None),
        "written by a server with no key"
    );
    let again = post(signed_addr, &token, path, bare_packet(author, &content)).await;
    assert_eq!(id_of(&again, "claim_id"), claim, "{again}");
    assert_eq!(stored_claim_signature(&pool, claim).await, (None, None));
}

/// `POST /api/v1/frames/:id/evidence` (`submit_evidence`): its WITHIN_FRAME
/// edge (claim -> frame, structural), SCOPED_BY (claim -> an applied context)
/// and CONTRIBUTES_TO (perspective -> claim), each under the stamped
/// transaction's savepoint. Its `evidence`-typed SUPPORTS / CONTRADICTS / GENERATED_BY edges
/// (and `assess_claim`'s) name a `mass_functions` id as `evidence`, which
/// `edges_validate_refs` refuses: dead writes (`unstamped_http_edge_writes.rs`),
/// so there is no row to check.
#[tokio::test(flavor = "multi_thread")]
async fn submit_evidence_attests_its_edges() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let agent = common::seed_system_agent(&pool).await;
    let claim =
        common::seed_claim(&pool, &format!("R-50 evidence target {}", Uuid::new_v4())).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['TRUE','FALSE']::text[]) \
         RETURNING id",
    )
    .bind(format!("r50-frame-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    // A context scoped to this frame only, whose (identity) filter modifier
    // applies, so the submission writes its SCOPED_BY edge.
    let context: Uuid = sqlx::query_scalar(
        "INSERT INTO contexts (name, context_type, applicable_frame_ids, modifier_type, parameters) \
         VALUES ($1, 'test', ARRAY[$2]::uuid[], 'filter', '{\"keep_indices\": [0, 1]}'::jsonb) \
         RETURNING id",
    )
    .bind(format!("r50-context-{}", Uuid::new_v4()))
    .bind(frame)
    .fetch_one(&pool)
    .await
    .expect("seed context");
    let token =
        common::mint_token_with_agent(&["claims:read", "claims:write", "evidence:write"], agent);
    let perspective = id_of(
        &post(
            addr,
            &token,
            "/api/v1/perspectives",
            serde_json::json!({
                "name": format!("R-50 evidence perspective {}", Uuid::new_v4()),
                "owner_agent_id": agent,
            }),
        )
        .await,
        "id",
    );
    post(
        addr,
        &token,
        &format!("/api/v1/frames/{frame}/evidence"),
        serde_json::json!({
            "claim_id": claim, "agent_id": agent,
            "masses": {"0": 0.8, "0,1": 0.2},
            "reliability": 1.0,
            "perspective_id": perspective,
        }),
    )
    .await;
    for (source, target, rel) in [
        (claim, context, "SCOPED_BY"),
        (perspective, claim, "CONTRIBUTES_TO"),
    ] {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                AND relationship = $3",
        )
        .bind(source)
        .bind(target)
        .bind(rel)
        .fetch_all(&pool)
        .await
        .expect(rel);
        assert_eq!(ids.len(), 1, "{rel}: {ids:?}");
        assert_attested(&pool, ids[0], signer_id, &format!("submit_evidence {rel}")).await;
    }
    let within: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'WITHIN_FRAME'",
    )
    .bind(claim)
    .bind(frame)
    .fetch_all(&pool)
    .await
    .expect("WITHIN_FRAME");
    assert_eq!(within.len(), 1, "{within:?}");
    assert_attested(&pool, within[0], signer_id, "submit_evidence WITHIN_FRAME").await;
}

/// A writer on the UNSTAMPED raw pool (`POST /api/v1/perspectives`'s
/// PERSPECTIVE_OF, through `EdgeRepository::create_signed`): signed too.
#[tokio::test(flavor = "multi_thread")]
async fn a_raw_pool_writer_attests_its_edge() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let owner = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["claims:write"], owner);
    let out = post(
        addr,
        &token,
        "/api/v1/perspectives",
        serde_json::json!({
            "name": format!("R-50 perspective {}", Uuid::new_v4()),
            "owner_agent_id": owner,
        }),
    )
    .await;
    let perspective = id_of(&out, "id");
    let edges = edges_of(&pool, perspective, "PERSPECTIVE_OF").await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_attested(&pool, edges[0], signer_id, "perspectives PERSPECTIVE_OF").await;
}

/// The single-edge CRUD and span writers, on the raw pool:
/// `POST /api/v1/evidence` (claim -> evidence DERIVED_FROM),
/// `POST /api/v1/reasoning-traces` (claim -> trace HAS_TRACE).
#[tokio::test(flavor = "multi_thread")]
async fn the_evidence_and_trace_writers_attest_their_edges() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let agent = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["claims:write", "evidence:write"], agent);
    let claim = common::seed_claim(&pool, &format!("R-50 crud target {}", Uuid::new_v4())).await;
    let between = |s: Uuid, t: Uuid, rel: &'static str| {
        let pool = pool.clone();
        async move {
            let ids: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                    AND relationship = $3",
            )
            .bind(s)
            .bind(t)
            .bind(rel)
            .fetch_all(&pool)
            .await
            .expect("edges");
            assert_eq!(ids.len(), 1, "{rel}: {ids:?}");
            ids[0]
        }
    };

    let ev = post(
        addr,
        &token,
        "/api/v1/evidence",
        serde_json::json!({
            "agent_id": agent, "claim_id": claim,
            "raw_content": "R-50 evidence body",
            "evidence_type": {
                "type": "observation", "observed_at": chrono::Utc::now(),
                "method": "test", "location": null
            },
        }),
    )
    .await;
    let e = between(claim, id_of(&ev, "id"), "DERIVED_FROM").await;
    assert_attested(&pool, e, signer_id, "evidence DERIVED_FROM").await;

    let tr = post(
        addr,
        &token,
        "/api/v1/reasoning-traces",
        serde_json::json!({
            "claim_id": claim, "agent_id": agent, "methodology": "deductive",
            "confidence": 0.7, "explanation": "R-50 trace",
        }),
    )
    .await;
    let e = between(claim, id_of(&tr, "id"), "HAS_TRACE").await;
    assert_attested(&pool, e, signer_id, "reasoning-traces HAS_TRACE").await;
}

/// The experiment loop (`POST /api/v1/experiments/new`, `.../:id/results`,
/// `.../:eid/results/:rid/analyze`): its four edges moved from raw `INSERT`
/// SQL to `EdgeRepository::create_signed`, so the write path itself changed.
/// Each handler swallows (`.ok()`) or maps the edge error, so the test pins the
/// exact count per relationship, the `properties` each raw INSERT wrote
/// (`'{}'`, or the JSON it bound), and the attestation.
#[tokio::test(flavor = "multi_thread")]
async fn the_experiment_loop_attests_its_edges() {
    let (url, pool) = pool().await;
    let (signer, signer_id) = api_signer(&pool).await;
    let (addr, _shutdown) = spawn_signed(&url, signer).await;
    let agent = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let hypothesis = common::seed_claim(
        &pool,
        &format!("R-50 experiment hypothesis {}", Uuid::new_v4()),
    )
    .await;
    // Every experiment write requires the hypothesis writable by the caller
    // (operator ruling R-51): its owning group in the caller's writable set.
    // The hypothesis is authored by another agent, so the caller gets there
    // through a `writer` membership in that group alone, as the `writer` arm
    // of `experiment_hypothesis_gate.rs` does.
    let hypothesis_group: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
            .bind(hypothesis)
            .fetch_one(&pool)
            .await
            .expect("hypothesis owning group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(hypothesis_group)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("caller writes the hypothesis's group");
    sqlx::query(
        "INSERT INTO frames (name, hypotheses) VALUES ('hypothesis_assessment', \
         ARRAY['true','false']::text[]) ON CONFLICT (name) DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("hypothesis_assessment frame");

    let created = post(
        addr,
        &token,
        "/api/v1/experiments/new",
        serde_json::json!({ "hypothesis_id": hypothesis, "agent_id": agent }),
    )
    .await;
    let experiment = id_of(&created, "experiment_id");
    let submitted = post(
        addr,
        &token,
        &format!("/api/v1/experiments/{experiment}/results"),
        serde_json::json!({
            "data_source": "instrument",
            "measurements": [
                {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
                {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02}
            ],
        }),
    )
    .await;
    let result = id_of(&submitted, "result_id");
    post(
        addr,
        &token,
        &format!("/api/v1/experiments/{experiment}/results/{result}/analyze"),
        serde_json::json!({
            "agent_id": agent, "direction": "supports",
            "scope_limitations": [], "expected_value": 0.0,
        }),
    )
    .await;

    let one = |source_type: &'static str, target: Uuid, rel: &'static str| {
        let pool = pool.clone();
        async move {
            let rows: Vec<(Uuid, Uuid, serde_json::Value)> = sqlx::query_as(
                "SELECT id, source_id, properties FROM edges \
                  WHERE source_type = $1 AND target_id = $2 AND relationship = $3",
            )
            .bind(source_type)
            .bind(target)
            .bind(rel)
            .fetch_all(&pool)
            .await
            .expect(rel);
            assert_eq!(rows.len(), 1, "{rel}: {rows:?}");
            rows.into_iter().next().unwrap()
        }
    };
    let (e, source, props) = one("experiment", hypothesis, "tests_hypothesis").await;
    assert_eq!(source, experiment);
    assert_eq!(props, serde_json::json!({}));
    assert_attested(&pool, e, signer_id, "tests_hypothesis").await;

    let (e, source, props) = one("experiment_result", experiment, "result_of").await;
    assert_eq!(source, result);
    assert_eq!(props, serde_json::json!({"data_source": "instrument"}));
    assert_attested(&pool, e, signer_id, "result_of").await;

    let (e, analysis, props) = one("analysis", result, "analyzes").await;
    assert_eq!(props, serde_json::json!({}));
    assert_attested(&pool, e, signer_id, "analyzes").await;

    // Since backlog 6e68279f the analysis concludes on the hypothesis (no
    // `provides_evidence` edge) and interprets the result's evidence row,
    // whose own edge to the hypothesis is written by the evidence writer.
    let (e, source, props) = one("analysis", hypothesis, "concludes").await;
    assert_eq!(source, analysis, "concludes comes from the same analysis");
    assert_eq!(props["direction"], serde_json::json!("supports"), "{props}");
    for k in [
        "precision_ratio",
        "evidence_strength",
        "m_evidence",
        "m_frame_ignorance",
        "m_open_world",
    ] {
        assert!(props[k].is_number(), "{k} in {props}");
    }
    assert_attested(&pool, e, signer_id, "concludes").await;

    let (e, evidence, props) = one("evidence", hypothesis, "supports").await;
    assert_eq!(props, serde_json::json!({}));
    assert_attested(&pool, e, signer_id, "the evidence row's supports").await;
    let (e, source, props) = one("evidence", analysis, "interpreted_by").await;
    assert_eq!(
        source, evidence,
        "the analysis interprets that evidence row"
    );
    assert_eq!(props, serde_json::json!({}));
    assert_attested(&pool, e, signer_id, "interpreted_by").await;
}
