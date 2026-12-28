#![cfg(feature = "db")]
//! PR-02 — every authenticated principal has an `agents.id`, and the two
//! registration gates are closed.
//!
//! Covers the acceptance lines `group_lifecycle.rs` does not:
//! * `AuthContext.agent_id` is non-null for every grant that mints through
//!   `POST /oauth/token`;
//! * `ensure_for_client` is idempotent and bootstraps exactly one personal
//!   group;
//! * the `key_kind='derived'` placeholder key is refused by the packet
//!   verifier;
//! * a freshly registered `client_type:"agent"` client is `pending` with zero
//!   granted scopes and cannot obtain a token at all.

mod viewer_fixture;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use epigraph_api::{create_router, ApiConfig, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

// =============================================================================
// FIXTURES
// =============================================================================

fn app(pool: PgPool) -> axum::Router {
    create_router(AppState::with_db(pool, ApiConfig::default()).with_dev_jwt_fallback())
}

async fn post_json(app: axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Seed a `service` OAuth client with a known secret, `status='active'`, and
/// `agent_id = NULL` — the shape every client created by `/oauth/register` or
/// by external provisioning has today. Returns `(row_id, client_id, secret)`.
async fn seed_service_client(pool: &PgPool, name: &str) -> (Uuid, String, String) {
    let secret_bytes: [u8; 32] = *blake3::hash(name.as_bytes()).as_bytes();
    let secret = hex::encode(secret_bytes);
    let hash = blake3::hash(&secret_bytes);
    let client_id = format!("epigraph_{}", hex::encode(&secret_bytes[..16]));

    // `services_must_have_legal_entity` requires both legal fields on a
    // client_type='service' row.
    let row: (Uuid,) = sqlx::query_as(
        r#"INSERT INTO oauth_clients
            (client_id, client_secret_hash, client_name, client_type,
             allowed_scopes, granted_scopes, status, agent_id,
             legal_entity_name, legal_contact_email)
           VALUES ($1, $2, $3, 'service', $4, $4, 'active', NULL, $3, 'ops@example.test')
           RETURNING id"#,
    )
    .bind(&client_id)
    .bind(hash.as_bytes().as_slice())
    .bind(name)
    .bind(vec!["claims:read".to_string(), "claims:write".to_string()])
    .fetch_one(pool)
    .await
    .expect("seed oauth client");

    (row.0, client_id, secret)
}

/// Decode a JWT payload without verifying (we only need the claims).
fn jwt_claims(token: &str) -> Value {
    use base64::Engine as _;
    let payload = token.split('.').nth(1).expect("jwt has a payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("jwt payload is base64url");
    serde_json::from_slice(&bytes).expect("jwt payload is JSON")
}

// =============================================================================
// 1. agent_id IS POPULATED ON EVERY GRANT
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn client_credentials_mints_a_token_carrying_an_agent_id(pool: PgPool) {
    let (row_id, client_id, secret) = seed_service_client(&pool, "cc-client").await;

    // Precondition: this is exactly the "agent_id is never populated" shape.
    let before: (Option<Uuid>,) =
        sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
            .bind(row_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(before.0.is_none());

    let (status, body) = post_json(
        app(pool.clone()),
        "/oauth/token",
        json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let claims = jwt_claims(body["access_token"].as_str().unwrap());
    let agent_id = claims["agent_id"]
        .as_str()
        .expect("agent_id claim must be present and non-null");
    let agent_id: Uuid = agent_id.parse().unwrap();

    // And it was persisted, so the NEXT mint reuses it.
    let after: (Option<Uuid>,) = sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(row_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(after.0, Some(agent_id));
}

/// A LEGACY chain of the client `client_id`, seeded as `client_credentials`
/// wrote one before it stopped issuing refresh tokens (RFC 6749 section
/// 4.4.3, backlog f78376c5): 32 random bytes, hex on the wire, the BLAKE3 hash
/// stored with the client's granted scopes, no family. Such chains stay live
/// in a deployed database until they lapse or are revoked, and the refresh
/// grant still serves them. Returns the hex token.
async fn legacy_chain(pool: &PgPool, client_id: &str) -> String {
    let (client, scopes): (Uuid, Vec<String>) =
        sqlx::query_as("SELECT id, granted_scopes FROM oauth_clients WHERE client_id = $1")
            .bind(client_id)
            .fetch_one(pool)
            .await
            .expect("the client row");
    let raw: [u8; 32] = rand::random();
    epigraph_db::repos::refresh_token::RefreshTokenRepository::create(
        pool,
        blake3::hash(&raw).as_bytes(),
        client,
        &scopes,
        chrono::Utc::now() + chrono::Duration::hours(24),
    )
    .await
    .expect("seed a legacy client_credentials chain");
    hex::encode(raw)
}

#[sqlx::test(migrations = "../../migrations")]
async fn refresh_token_grant_also_carries_the_agent_id(pool: PgPool) {
    let (_row_id, client_id, secret) = seed_service_client(&pool, "refresh-client").await;

    let (_, first) = post_json(
        app(pool.clone()),
        "/oauth/token",
        json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
        }),
    )
    .await;
    let first_agent = jwt_claims(first["access_token"].as_str().unwrap())["agent_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        first.get("refresh_token").is_none(),
        "client_credentials issues no refresh token: {first}"
    );
    let refresh = legacy_chain(&pool, &client_id).await;

    let (status, body) = post_json(
        app(pool.clone()),
        "/oauth/token",
        json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh,
            "client_id": client_id,
            "client_secret": secret,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let claims = jwt_claims(body["access_token"].as_str().unwrap());
    assert_eq!(
        claims["agent_id"].as_str(),
        Some(first_agent.as_str()),
        "the refresh grant must resolve the SAME principal, not a second one"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn ensure_for_client_is_idempotent(pool: PgPool) {
    let (row_id, client_id, secret) = seed_service_client(&pool, "idem-client").await;

    for _ in 0..3 {
        let (status, body) = post_json(
            app(pool.clone()),
            "/oauth/token",
            json!({
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": secret,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let agent_id: (Uuid,) = sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(row_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    // Exactly one agent, one personal group, one live membership.
    let agents: (i64,) = sqlx::query_as("SELECT count(*) FROM agents WHERE id = $1")
        .bind(agent_id.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(agents.0, 1);

    let groups: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM groups WHERE created_by_agent_id = $1 AND kind = 'personal'",
    )
    .bind(agent_id.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(groups.0, 1, "exactly one personal group per principal");

    let memberships: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM group_memberships WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(agent_id.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(memberships.0, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_principal_has_a_personal_group_from_its_first_token(pool: PgPool) {
    let (row_id, client_id, secret) = seed_service_client(&pool, "personal-client").await;

    let (status, _) = post_json(
        app(pool.clone()),
        "/oauth/token",
        json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let agent_id: (Uuid,) = sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(row_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let g: (String, String, i32, i64) = sqlx::query_as(
        "SELECT did_key, kind, octet_length(public_key), \
                (SELECT count(*) FROM group_key_epochs e WHERE e.group_id = g.id) \
         FROM groups g WHERE created_by_agent_id = $1",
    )
    .bind(agent_id.0)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(
        g.0,
        format!("did:epigraph:personal:{}", agent_id.0),
        "the deterministic did_key is what makes ensure_personal_group idempotent"
    );
    assert_eq!(g.1, "personal");
    // groups_public_key_shape (migration 060) requires a 0-byte key for any
    // kind <> 'team'. A personal group holds no key material at all...
    assert_eq!(g.2, 0);
    // ...so it also has no key epoch.
    assert_eq!(g.3, 0, "a personal group must carry no key epochs");

    // The principal is the admin of its own personal group.
    let role: (String, i32) = sqlx::query_as(
        "SELECT role, octet_length(wrapped_key_share) FROM group_memberships \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(agent_id.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(role.0, "admin");
    assert_eq!(role.1, 0, "nothing to wrap for a keyless personal group");
}

// =============================================================================
// 2. THE DERIVED KEY IS NOT A SIGNATURE VERIFIER
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn a_derived_key_is_refused_by_the_packet_verifier(pool: PgPool) {
    let (row_id, client_id, secret) = seed_service_client(&pool, "derived-client").await;

    // Mint once so the placeholder principal exists.
    let (status, _) = post_json(
        app(pool.clone()),
        "/oauth/token",
        json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let agent: (Uuid,) = sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(row_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    // It really is a 32-byte placeholder, flagged as such.
    let kind: (String, i32) =
        sqlx::query_as("SELECT key_kind, octet_length(public_key) FROM agents WHERE id = $1")
            .bind(agent.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kind.0, "derived");
    assert_eq!(kind.1, 32, "it must satisfy agents_public_key_length");

    // Now submit a packet claiming to be signed by that agent, with signatures
    // REQUIRED. `AgentRepository::public_key_if_signer` filters
    // key_kind='ed25519', so the placeholder is invisible to the verifier and
    // the request is refused as an unregistered signer — never accepted, and
    // never a 500 from feeding a hash output to an Ed25519 verifier.
    let signing_app = create_router(
        AppState::with_db(
            pool.clone(),
            ApiConfig {
                require_packet_signatures: true,
                ..ApiConfig::default()
            },
        )
        .with_dev_jwt_fallback(),
    );

    let packet = json!({
        "claim": {
            "content": "a claim signed by nobody",
            "initial_truth": 0.9,
            "agent_id": agent.0,
        },
        "evidence": [],
        "reasoning_trace": {
            "methodology": "inductive",
            "inputs": [],
            "confidence": 0.8,
            "explanation": "derived-key rejection test",
        },
        "signature": "0".repeat(128),
    });

    // /api/v1/submit/packet is on the protected router, so it needs a token.
    let bearer = {
        let cfg = epigraph_api::oauth::JwtConfig::from_secret(
            std::env::var("EPIGRAPH_JWT_SECRET")
                .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string())
                .as_bytes(),
        );
        cfg.issue_access_token(
            row_id,
            vec!["claims:write".to_string()],
            "service",
            None,
            Some(agent.0),
            chrono::Duration::minutes(60),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .unwrap()
        .0
    };

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/submit/packet")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(packet.to_string()))
        .unwrap();
    let resp = signing_app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a derived placeholder key must never satisfy the signature path: {body}"
    );
    assert_eq!(body["error"], "SignatureError", "{body}");
    // The SPECIFIC message, not just the error class. `submit.rs` returns the
    // same "SignatureError" class for an ordinary failed verification, and a
    // BLAKE3 output decompresses to a valid Edwards point about half the time —
    // so `error == "SignatureError"` alone passes on UNFIXED code roughly half
    // the runs (the other half takes the `Err(e)` 500 arm). This string is
    // produced only by the `public_key_if_signer` miss, i.e. only by the
    // key_kind filter actually being there.
    assert_eq!(
        body["message"], "Agent not registered, or is not an Ed25519 signer",
        "the derived key must be rejected by the key_kind filter, not merely fail \
         verification: {body}"
    );

    // Nothing was written.
    let claims: (i64,) = sqlx::query_as("SELECT count(*) FROM claims WHERE agent_id = $1")
        .bind(agent.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(claims.0, 0);
}

// =============================================================================
// 3. THE AUTO-ACTIVATION KILL
// =============================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn a_freshly_registered_agent_client_cannot_read_a_claim(pool: PgPool) {
    // An active human client exists, as in any deployment. Since migration
    // 348 the registration names no owner (backlog be024524;
    // `agent_registration_owner.rs`), so this one is not the agent's owner.
    sqlx::query(
        r#"INSERT INTO oauth_clients
            (client_id, client_name, client_type, allowed_scopes, granted_scopes, status)
           VALUES ('epigraph_owner_human', 'Owner', 'human', '{}', '{}', 'active')"#,
    )
    .execute(&pool)
    .await
    .expect("seed owner human client");

    let agent_pubkey = hex::encode(blake3::hash(b"drive-by-agent").as_bytes());

    let (status, body) = post_json(
        app(pool.clone()),
        "/oauth/register",
        json!({
            "client_name": "Drive-by Harvester",
            "client_type": "agent",
            "client_id": agent_pubkey,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // THE GATE. This arm used to return status="active" with eleven scopes
    // including claims:write and ingest:write — an unauthenticated POST yielded
    // a usable write credential.
    assert_eq!(
        body["status"], "pending",
        "an agent registration must NOT be auto-activated: {body}"
    );

    let row: (String, Vec<String>, Vec<String>) = sqlx::query_as(
        "SELECT status, allowed_scopes, granted_scopes FROM oauth_clients WHERE client_id = $1",
    )
    .bind(&agent_pubkey)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.0, "pending");
    assert!(
        row.2.is_empty(),
        "granted_scopes must be EMPTY until an admin approves; got {:?}",
        row.2
    );
    // allowed_scopes records what an admin MAY approve, and must not include
    // anything an approval should have to think about twice.
    assert!(
        !row.1.is_empty(),
        "allowed_scopes records the approvable set"
    );
    for forbidden in [
        "instance:admin",
        "claims:admin",
        "ingest:write",
        "agents:write",
    ] {
        assert!(
            !row.1.contains(&forbidden.to_string()),
            "allowed_scopes must not propose {forbidden}"
        );
    }

    // And no token can be obtained: get_by_client_id filters status='active',
    // so there is no credential with which to read a claim. A pending client
    // reads as unknown: RFC 6749 `invalid_client` (400, backlog 31d799b3).
    let (status, body) = post_json(
        app(pool.clone()),
        "/oauth/token",
        json!({
            "grant_type": "client_credentials",
            "client_id": agent_pubkey,
            "client_secret": "irrelevant",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a pending client must not obtain a token: {body}"
    );
    assert_eq!(body["error"], "invalid_client", "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
}

// =============================================================================
// 4. THE INVARIANT RATCHET
// =============================================================================

/// PR-02's headline acceptance is "`AuthContext.agent_id` is non-null for every
/// authenticated request". Nothing in the type system enforces it:
/// `issue_access_token` takes `Option<Uuid>`, and a FIFTH mint site added by a
/// later PR would reintroduce `None` silently — the runtime tests all mint
/// through the four sites that already pass `Some(..)`, so none of them would
/// fail.
///
/// So: source inspection over the whole `src/` tree. Every `issue_access_token`
/// call outside a `#[cfg(test)]` module must pass `Some(...)`, never a literal
/// `None`, for the `agent_id` argument.
///
/// PR-03's `ViewerExtractor` resolves a `Viewer` from that claim, so a `None`
/// here becomes a 401 on every protected content route there. Catching it as a
/// failing assertion in PR-02 is cheaper than as an outage in PR-03.
#[test]
fn every_production_token_mint_carries_an_agent_id() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);

    let mut sites = 0usize;
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read source");

        // Drop `#[cfg(test)] mod tests { .. }` bodies by brace depth. The test
        // helpers inside them legitimately mint `None`-principal tokens to
        // exercise the rejection paths.
        let mut code = String::new();
        let mut skip_depth: Option<i32> = None;
        let mut pending_cfg_test = false;
        for line in text.lines() {
            match skip_depth {
                Some(depth) => {
                    let d =
                        depth + line.matches('{').count() as i32 - line.matches('}').count() as i32;
                    skip_depth = if d <= 0 { None } else { Some(d) };
                }
                None => {
                    if pending_cfg_test && line.contains("mod ") && line.contains('{') {
                        pending_cfg_test = false;
                        skip_depth = Some(1);
                        continue;
                    }
                    if line.trim_start().starts_with("#[cfg(test)]") {
                        pending_cfg_test = true;
                        continue;
                    }
                    pending_cfg_test = false;
                    code.push_str(line);
                    code.push('\n');
                }
            }
        }

        // Normalise whitespace so a rustfmt-wrapped argument list is one string.
        let flat = code.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut rest = flat.as_str();
        while let Some(i) = rest.find(".issue_access_token(") {
            rest = &rest[i + ".issue_access_token(".len()..];
            // The argument list ends at the matching ')'.
            let mut depth = 1i32;
            let mut end = rest.len();
            for (j, c) in rest.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = j;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let args = &rest[..end];
            sites += 1;
            assert!(
                !args.contains("None,"),
                "{}: issue_access_token must pass Some(agent_id), never None — \
                 PR-02 acceptance: AuthContext.agent_id is non-null for every \
                 authenticated request. Args: {args}",
                file.display()
            );
            assert!(
                args.contains("Some("),
                "{}: issue_access_token argument list carries no Some(agent_id): {args}",
                file.display()
            );
            rest = &rest[end..];
        }
    }

    // Guard against the walk silently finding nothing (a refactor that renames
    // the method, or moves the mint sites out of `src/`, must fail loudly here
    // rather than pass vacuously).
    assert_eq!(
        sites, 6,
        "expected exactly 6 production token-mint sites (4 in oauth/token.rs, the fourth the \
         elevate grant (elevation plan EL-5), 1 in oauth/providers/provision.rs, 1 in \
         oauth/run_token.rs, the run-token grant); found {sites}. A new one must pass \
         Some(agent_id) and this count must be updated deliberately."
    );
}

// =============================================================================
// 5. ensure_for_client — WHICH agents ROW A CLIENT SPEAKS AS
// =============================================================================

/// An `agent` client's `client_id` IS its hex Ed25519 public key
/// (`oauth/register.rs` requires it; `oauth/token.rs` decodes it to verify the
/// client assertion). So such a client already HAS a signing identity, and the
/// kernel resolves that identity elsewhere by `agents.public_key`
/// (`routes/policies.rs`, `routes/workflows.rs`).
///
/// `ensure_for_client` used to derive a placeholder unconditionally, so the
/// token's `agent_id` named a `key_kind='derived'` row while the agent's own
/// claims were authored under a different one. Under PR-03/PR-07, where the JWT
/// principal becomes the viewer identity, an agent's own claims would then be
/// invisible to its own token.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_client_speaks_as_its_own_ed25519_agent_row(pool: PgPool) {
    let pubkey: [u8; 32] = *blake3::hash(b"real-signer").as_bytes();
    let pubkey_hex = hex::encode(pubkey);

    let real: (Uuid,) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES ($1, 'real signer', 'ed25519') RETURNING id",
    )
    .bind(pubkey.as_slice())
    .fetch_one(&pool)
    .await
    .expect("seed ed25519 agent");

    sqlx::query(
        r#"INSERT INTO oauth_clients
            (client_id, client_name, client_type, allowed_scopes, granted_scopes, status)
           VALUES ('epigraph_owner_h', 'Owner', 'human', '{}', '{}', 'active')"#,
    )
    .execute(&pool)
    .await
    .unwrap();

    let owner: (Uuid,) =
        sqlx::query_as("SELECT id FROM oauth_clients WHERE client_id = 'epigraph_owner_h'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let client: (Uuid,) = sqlx::query_as(
        r#"INSERT INTO oauth_clients
            (client_id, client_name, client_type, allowed_scopes, granted_scopes, status, owner_id)
           VALUES ($1, 'agent', 'agent', '{}', '{}', 'active', $2) RETURNING id"#,
    )
    .bind(&pubkey_hex)
    .bind(owner.0)
    .fetch_one(&pool)
    .await
    .expect("seed agent client");

    let mut conn = pool.acquire().await.unwrap();
    let resolved =
        epigraph_db::repos::agent::AgentRepository::ensure_for_client(&mut conn, client.0)
            .await
            .expect("ensure_for_client");

    assert_eq!(
        resolved.as_uuid(),
        real.0,
        "an agent client must speak as the ed25519 agents row holding its client_id, \
         not as a second derived placeholder"
    );

    // And no derived twin was minted alongside it.
    let derived: (i64,) = sqlx::query_as("SELECT count(*) FROM agents WHERE key_kind = 'derived'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(derived.0, 0, "no placeholder should exist for this client");
}

/// The `ON CONFLICT (public_key) DO UPDATE` in `ensure_for_client` must NOT
/// adopt a pre-existing row that is a real signer.
///
/// `POST /api/v1/agents` accepts an arbitrary 32-byte `public_key` from any
/// `agents:write` holder, and `oauth_clients.id` is exposed as the JWT `sub`, so
/// pre-creating an agent at
/// `blake3::derive_key("epigraph-oauth-client", <victim client uuid>)` with a key
/// you hold the private half of would otherwise make you that client's
/// principal — WITH a real verifier, defeating `public_key_if_signer` entirely.
#[sqlx::test(migrations = "../../migrations")]
async fn ensure_for_client_refuses_to_adopt_an_ed25519_squatter(pool: PgPool) {
    let (row_id, _client_id, _secret) = seed_service_client(&pool, "squatted-client").await;

    // The attacker pre-creates the row at exactly the derived key, as a signer.
    let derived = blake3::derive_key("epigraph-oauth-client", row_id.as_bytes());
    sqlx::query(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES ($1, 'squatter', 'ed25519')",
    )
    .bind(derived.as_slice())
    .execute(&pool)
    .await
    .expect("seed squatter");

    let mut conn = pool.acquire().await.unwrap();
    let err = epigraph_db::repos::agent::AgentRepository::ensure_for_client(&mut conn, row_id)
        .await
        .expect_err("must refuse to adopt a non-derived row");
    assert!(
        matches!(err, epigraph_db::DbError::DuplicateKey { .. }),
        "expected DuplicateKey, got {err:?}"
    );

    // The client is left UNLINKED — a hard failure, not a silent adoption.
    let after: (Option<Uuid>,) = sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(row_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(after.0.is_none());
}

/// `ensure_personal_group` must NOT revive a revoked epoch-0 membership.
///
/// This arm used to pin the opposite. Migration 077's body ended in `ON
/// CONFLICT (group_id, agent_id, epoch) DO UPDATE SET revoked_at = NULL, role =
/// 'admin'`, and this test asserted the revival, on the argument that an
/// untargeted `DO NOTHING` would leave the agent "with NO live membership in its
/// own personal group, permanently". That permanence is the POINT when the row
/// was revoked on purpose: an operator's revocation is not something a token
/// mint, a recall or a new MCP session has standing to reverse, and three
/// callers reached the revival from a blind read (F1, #493, #498). Migration 105
/// refuses instead, with a named error; restoring the row is an operator action.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoked_personal_group_membership_is_not_revived(pool: PgPool) {
    let key: [u8; 32] = *blake3::hash(b"personal-revive").as_bytes();
    let agent: (Uuid,) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, 'p') RETURNING id",
    )
    .bind(key.as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let group_id =
        epigraph_db::repos::agent::AgentRepository::ensure_personal_group(&mut conn, agent.0)
            .await
            .expect("first call");

    sqlx::query("UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1")
        .bind(group_id)
        .execute(&pool)
        .await
        .unwrap();

    let again =
        epigraph_db::repos::agent::AgentRepository::ensure_personal_group(&mut conn, agent.0).await;
    assert!(
        matches!(again, Err(epigraph_db::DbError::MembershipRevoked { .. })),
        "a revoked membership must be refused by name, got {again:?}"
    );

    let role = epigraph_db::GroupMembershipRepository::get_member_role(&pool, group_id, agent.0)
        .await
        .unwrap();
    assert_eq!(
        role, None,
        "the agent must hold NO live membership: still revoked"
    );

    // Exactly one row: neither revived nor duplicated.
    let n: (i64,) = sqlx::query_as("SELECT count(*) FROM group_memberships WHERE group_id = $1")
        .bind(group_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n.0, 1);
}

/// The token-mint caller of `ensure_personal_group`: an agent client whose real
/// ed25519 agent row holds only a REVOKED personal membership.
///
/// `ensure_for_client` adopts that row and, as its last step, provisions the
/// personal group. Migration 077's body revived the revocation there, on the
/// cold path of the client's first mint. Now the step refuses by name, the
/// caller's transaction is aborted, and the client is left UNLINKED — the token
/// route maps the refusal to 403 (`oauth/token.rs::principal_agent_id`), and
/// every later mint refuses the same way until an operator restores the row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_first_mint_for_a_revoked_agent_is_refused_and_leaves_it_revoked(pool: PgPool) {
    let pubkey: [u8; 32] = *blake3::hash(b"revoked-signer").as_bytes();
    let real: (Uuid,) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES ($1, 'revoked signer', 'ed25519') RETURNING id",
    )
    .bind(pubkey.as_slice())
    .fetch_one(&pool)
    .await
    .expect("seed ed25519 agent");
    let mut conn = pool.acquire().await.unwrap();
    let group =
        epigraph_db::repos::agent::AgentRepository::ensure_personal_group(&mut conn, real.0)
            .await
            .expect("provision");
    drop(conn);
    sqlx::query("UPDATE group_memberships SET revoked_at = now() WHERE agent_id = $1")
        .bind(real.0)
        .execute(&pool)
        .await
        .unwrap();

    // `agents_must_have_owner`: an agent client needs an owning client row.
    let owner: (Uuid,) = sqlx::query_as(
        r#"INSERT INTO oauth_clients
            (client_id, client_name, client_type, allowed_scopes, granted_scopes, status)
           VALUES ('epigraph_owner_revoked', 'Owner', 'human', '{}', '{}', 'active') RETURNING id"#,
    )
    .fetch_one(&pool)
    .await
    .expect("seed owner client");
    let client: (Uuid,) = sqlx::query_as(
        r#"INSERT INTO oauth_clients
            (client_id, client_name, client_type, allowed_scopes, granted_scopes, status, owner_id)
           VALUES ($1, 'revoked agent', 'agent', '{}', '{}', 'active', $2) RETURNING id"#,
    )
    .bind(hex::encode(pubkey))
    .bind(owner.0)
    .fetch_one(&pool)
    .await
    .expect("seed agent client");

    // The same shape as `principal_agent_id`: one transaction.
    let mut tx = pool.begin().await.unwrap();
    let res =
        epigraph_db::repos::agent::AgentRepository::ensure_for_client(&mut tx, client.0).await;
    drop(tx);
    assert!(
        matches!(res, Err(epigraph_db::DbError::MembershipRevoked { .. })),
        "the first mint for a revoked agent must be refused by name, got {res:?}"
    );

    let live: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(real.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live.0, 0, "the revocation must stand");
    let linked: (Option<Uuid>,) =
        sqlx::query_as("SELECT agent_id FROM oauth_clients WHERE id = $1")
            .bind(client.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        linked.0.is_none(),
        "the refused mint must leave the client unlinked"
    );

    // And the HTTP mapping is a 403, not a 500.
    let api: epigraph_api::errors::ApiError = epigraph_db::DbError::MembershipRevoked {
        message: "x".to_string(),
    }
    .into();
    assert!(
        matches!(api, epigraph_api::errors::ApiError::Forbidden { .. }),
        "a revoked membership is a denial, got {api:?}"
    );
}

/// `POST /api/v1/submit/packet` by an author whose personal membership is
/// REVOKED: a 403 that names neither the agent nor the group, nothing written,
/// the revocation standing. The route builds its own `(StatusCode,
/// ErrorResponse)` pairs, so `From<DbError>`'s 403 did not reach it. Before
/// `submit.rs::author_tenancy_error` it answered 500 with migration 105's
/// message, agent and group ids included, in the body (batch F review).
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoked_author_packet_is_a_403_that_leaks_no_ids(pool: PgPool) {
    let pubkey: [u8; 32] = *blake3::hash(b"revoked-packet-author").as_bytes();
    let (author,): (Uuid,) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES ($1, 'revoked packet author', 'ed25519') RETURNING id",
    )
    .bind(pubkey.as_slice())
    .fetch_one(&pool)
    .await
    .expect("seed ed25519 agent");
    let mut conn = pool.acquire().await.unwrap();
    let group =
        epigraph_db::repos::agent::AgentRepository::ensure_personal_group(&mut conn, author)
            .await
            .expect("provision");
    drop(conn);
    sqlx::query("UPDATE group_memberships SET revoked_at = now() WHERE agent_id = $1")
        .bind(author)
        .execute(&pool)
        .await
        .unwrap();

    let bearer = {
        let cfg = epigraph_api::oauth::JwtConfig::from_secret(
            std::env::var("EPIGRAPH_JWT_SECRET")
                .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string())
                .as_bytes(),
        );
        cfg.issue_access_token(
            Uuid::new_v4(),
            vec!["claims:write".to_string()],
            "service",
            None,
            Some(author),
            chrono::Duration::minutes(60),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .unwrap()
        .0
    };
    let packet = json!({
        "claim": {
            "content": "a claim by a revoked author",
            "initial_truth": 0.9,
            "agent_id": author,
        },
        "evidence": [],
        "reasoning_trace": {
            "methodology": "inductive",
            "inputs": [],
            "confidence": 0.8,
            "explanation": "revoked-author packet test",
        },
        "signature": "0".repeat(128),
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/submit/packet")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(packet.to_string()))
        .unwrap();
    let resp = app(pool.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a revoked author is a denial, not a server fault: {text}"
    );
    assert!(
        !text.contains(&author.to_string()) && !text.contains(&group.to_string()),
        "the body must not carry the agent or group id: {text}"
    );
    let (claims,): (i64,) = sqlx::query_as("SELECT count(*) FROM claims WHERE agent_id = $1")
        .bind(author)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(claims, 0, "nothing may be written");
    let (live,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM group_memberships WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(author)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live, 0, "the revocation must stand");
}

// =============================================================================
// REAL NAMES AT PROVISIONING (human-identity visibility spec, section 9; T7)
// =============================================================================

/// Insert an unlinked OAuth client of `client_type` with `client_id`,
/// `client_name` and `legal_contact_email`, as its creator would. Returns the
/// row id.
async fn seed_client(
    pool: &PgPool,
    client_id: &str,
    client_type: &str,
    client_name: &str,
    email: Option<&str>,
) -> Uuid {
    let legal_name = (client_type == "service").then_some("Fixture Org");
    sqlx::query_scalar(
        r#"INSERT INTO oauth_clients
            (client_id, client_name, client_type, allowed_scopes, granted_scopes, status,
             agent_id, legal_entity_name, legal_contact_email)
           VALUES ($1, $2, $3, ARRAY['claims:read'], ARRAY['claims:read'], 'active', NULL, $4, $5)
           RETURNING id"#,
    )
    .bind(client_id)
    .bind(client_name)
    .bind(client_type)
    .bind(legal_name)
    .bind(email)
    .fetch_one(pool)
    .await
    .expect("seed oauth client")
}

/// Materialise the client's principal through the real
/// `AgentRepository::ensure_for_client` and return the new row's
/// `(display_name, profile_visibility)`.
async fn mint(pool: &PgPool, row: Uuid) -> (Option<String>, String) {
    let mut tx = pool.begin().await.expect("begin");
    let agent = epigraph_db::AgentRepository::ensure_for_client(&mut tx, row)
        .await
        .expect("ensure_for_client");
    tx.commit().await.expect("commit");
    sqlx::query_as("SELECT display_name, profile_visibility FROM agents WHERE id = $1")
        .bind(agent.as_uuid())
        .fetch_one(pool)
        .await
        .expect("agent row")
}

fn placeholder(row: Uuid) -> Option<String> {
    Some(format!("oauth:{row}"))
}

/// Operator ruling 1: a provider-provisioned person (`<provider>:<subject>`
/// client id, the shape only `provision_external_user_client` mints) gets the
/// name the provider asserted, and starts as `'group'` (not consented).
#[sqlx::test(migrations = "../../migrations")]
async fn a_provider_human_principal_is_named_as_the_provider_asserted(pool: PgPool) {
    let row = seed_client(
        &pool,
        "google:subject-ada",
        "human",
        "Ada Example",
        Some("ada.example@example.test"),
    )
    .await;
    let (name, profile) = mint(&pool, row).await;
    assert_eq!(name.as_deref(), Some("Ada Example"));
    assert_eq!(profile, "group", "a new human principal is not opted in");

    // Finding L14: the real name never reaches the world-readable events log.
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%Ada Example%'")
            .fetch_one(&pool)
            .await
            .expect("events");
    assert_eq!(
        leaked, 0,
        "provisioning wrote the person's name into an event"
    );
}

/// Production mints on the APPLICATION role (`oauth/token.rs` on the request
/// DSN), not on the harness superuser: the name read must work there, or
/// every first sign-in of a person fails.
#[sqlx::test(migrations = "../../migrations")]
async fn a_provider_human_is_named_when_minted_on_the_application_role(pool: PgPool) {
    let row = seed_client(
        &pool,
        "google:subject-app-role",
        "human",
        "Cora Approle",
        Some("cora.approle@example.test"),
    )
    .await;
    let app = viewer_fixture::downgraded_pool(&pool, "epigraph_app").await;
    let mut tx = app.begin().await.expect("begin");
    let who: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *tx)
        .await
        .expect("session_user");
    assert_eq!(who, "epigraph_app", "CALIBRATION: minted on the app role");
    let agent = epigraph_db::AgentRepository::ensure_for_client(&mut tx, row)
        .await
        .expect("ensure_for_client on the application role");
    tx.commit().await.expect("commit");
    let (name, profile): (Option<String>, String) =
        sqlx::query_as("SELECT display_name, profile_visibility FROM agents WHERE id = $1")
            .bind(agent.as_uuid())
            .fetch_one(&pool)
            .await
            .expect("agent row");
    assert_eq!(name.as_deref(), Some("Cora Approle"));
    assert_eq!(profile, "group");
}

/// The email guard: `provision.rs` stores `identity.name.unwrap_or(email)` as
/// `client_name`, so a provider client with no asserted name carries the
/// EMAIL there. An email (any letter case), a name with an `@`, and a
/// spoofable name (bidi override) never become `display_name`: the placeholder
/// stays.
#[sqlx::test(migrations = "../../migrations")]
async fn a_provider_client_without_a_usable_name_keeps_the_placeholder(pool: PgPool) {
    let email = "ben.example@example.test";
    for (i, client_name) in [
        email,
        "BEN.EXAMPLE@EXAMPLE.TEST",
        "ben at example@x.test",
        "Ben\u{202E}elpmaxE",
    ]
    .into_iter()
    .enumerate()
    {
        let row = seed_client(
            &pool,
            &format!("google:subject-ben-{i}"),
            "human",
            client_name,
            Some(email),
        )
        .await;
        let (name, profile) = mint(&pool, row).await;
        assert_eq!(
            name,
            placeholder(row),
            "{client_name:?} must not be the name"
        );
        assert_eq!(profile, "group");
    }
}

/// A DCR or legacy human registration chooses its own `client_name`, so it
/// is never a provider-asserted name; a service keeps today's behaviour,
/// including the `'public'` profile of a non-human.
#[sqlx::test(migrations = "../../migrations")]
async fn registered_humans_and_services_keep_the_placeholder(pool: PgPool) {
    let dcr = seed_client(
        &pool,
        "epigraph_0123456789abcdef0123456789abcdef",
        "human",
        "Ada Example",
        None,
    )
    .await;
    let (name, profile) = mint(&pool, dcr).await;
    assert_eq!(
        name,
        placeholder(dcr),
        "a self-registered human chose that name"
    );
    assert_eq!(profile, "group", "it is still a human principal");

    let svc = seed_client(
        &pool,
        "epigraph_fedcba9876543210fedcba9876543210",
        "service",
        "Ada Example",
        Some("ops@example.test"),
    )
    .await;
    let (name, profile) = mint(&pool, svc).await;
    assert_eq!(name, placeholder(svc));
    assert_eq!(profile, "public", "a non-human keeps the public default");
}

/// The discriminator (spec section 9.2) is "the client id contains `:`",
/// which only provider provisioning mints. Pins every production creator of
/// `oauth_clients` rows and how each forms its id, so a new creator, or one
/// that starts minting `:` ids, fails here instead of silently naming
/// self-registered clients after their chosen `client_name`.
#[test]
fn only_provider_provisioning_mints_a_colon_client_id() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |rel: &str| {
        std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
    };
    let mut creators = Vec::new();
    for dir in [
        "epigraph-api/src",
        "epigraph-cli/src",
        "epigraph-db/src",
        "epigraph-mcp/src",
    ] {
        let mut stack = vec![root.join(dir)];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).expect("read_dir").flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let src = std::fs::read_to_string(&p).expect("read");
                    if ["create(", "create_conn("]
                        .iter()
                        .any(|f| src.contains(&format!("OAuthClientRepository::{f}")))
                    {
                        let rel = p
                            .strip_prefix(&root)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned();
                        creators.push(rel);
                    }
                }
            }
        }
    }
    creators.sort();
    assert_eq!(
        creators,
        [
            "epigraph-api/src/oauth/providers/provision.rs",
            "epigraph-api/src/oauth/register.rs",
            "epigraph-api/src/routes/agents.rs",
            "epigraph-cli/src/bootstrap.rs",
        ],
        "the production creators of oauth_clients rows changed: review how the new one forms \
         its client_id against AgentRepository::ensure_for_client's ':' discriminator"
    );
    assert!(read("epigraph-api/src/oauth/providers/provision.rs")
        .contains(r#"format!("{}:{}", provider.name(), identity.subject)"#));
    for rel in [
        "epigraph-api/src/oauth/register.rs",
        "epigraph-cli/src/bootstrap.rs",
    ] {
        let src = read(rel);
        assert!(
            src.contains(r#"format!("epigraph_{}", hex::encode(rng.gen::<[u8; 16]>()))"#),
            "{rel} must keep minting epigraph_<hex> ids"
        );
    }
    // routes/agents.rs creates `agent` clients, whose id is the hex public key.
    assert!(read("epigraph-api/src/routes/agents.rs").contains("\"agent\","));
}
