//! PR-21 — the seal ceremony over its own HTTP surface.
//!
//! `crates/epigraph-db/tests/seal_side_channels.rs` is where the §6.5.4 TCB
//! mutation is measured, corpus-wide, against a `pg_dump`. This file measures
//! the other half: the ROUTE contract — who may ask for a manifest, what a
//! commit must contain, and what happens when it does not contain it.
//!
//! # It plays the client, because there is no other way to test this
//!
//! Seal is client-driven and the server holds no key, so an end-to-end test has
//! to derive an epoch key, pad, and produce field-tagged ciphertext exactly as
//! `epigraph-privatize` does. It uses `epigraph-privacy` rather than
//! hand-rolled bytes for the reason the CLI's own tests give: hand-rolled bytes
//! would assert this file's idea of the wire format instead of the one the tool
//! writes.

#[path = "privatization_fixture.rs"]
mod fx;

use epigraph_api::errors::ApiError;
use epigraph_api::routes::privatization as routes;
use epigraph_crypto::EncryptedPayload;
use epigraph_privacy::{decrypt_content, encrypt_content, encryptor::FieldTag, pad, unpad};
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

use base64::Engine as _;

/// The base key the fixture stands in for a KMS handle with.
const BASE_KEY: [u8; 32] = [0x7c; 32];

/// The bucket every plan here is created at.
const PAD_TO: u32 = 256;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Promote the fixture's target group to a keyed `team` with an active epoch.
///
/// Migration 081's plan guard refuses `mode='seal'` against anything else, and
/// `groups_public_key_shape` requires 32 bytes on a keyed group. Done here
/// rather than in `World::seed` because every other test in this slice is about
/// `restrict` and must keep exercising the ordinary shape.
async fn make_keyed(pool: &PgPool, group: Uuid) {
    sqlx::query(
        "UPDATE groups SET kind = 'team', public_key = decode(repeat('ab', 32), 'hex') \
          WHERE id = $1",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("promote the target group");
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed the active key epoch");
}

/// A claim owned by the seal target, with one version and one evidence row.
async fn seed_subject(pool: &PgPool, world: &fx::World, content: &str) -> Uuid {
    let claim = viewer_fixture::seed_public_claim(pool, world.actor, content).await;
    // The unseal's own embedding job is what this file counts and drains.
    fx::retire_outbox_job(pool, claim).await;
    sqlx::query(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value, \
                                     created_by, visibility, owner_group_id) \
         SELECT $1, 1, $2, 0.8, $3, c.visibility, c.owner_group_id \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .bind(content)
    .bind(world.actor)
    .execute(pool)
    .await
    .expect("seed a version");
    let evidence = viewer_fixture::seed_evidence(pool, claim, "document").await;
    sqlx::query("UPDATE evidence SET raw_content = $2 WHERE id = $1")
        .bind(evidence)
        .bind(content)
        .execute(pool)
        .await
        .expect("give the evidence plaintext");
    claim
}

/// Create a `seal` plan through the ROUTE and apply it.
///
/// Through the route, because "the route no longer answers 501 for
/// `mode='seal'`" is one of the things this file is here to assert, and a plan
/// persisted through the repository would prove nothing about it.
async fn applied_seal_plan(pool: &PgPool, world: &fx::World, seeds: &[Uuid]) -> Uuid {
    let state = fx::split_state(pool).await;
    let auth = fx::auth_for(world.actor);

    let (status, preview) = routes::create_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state.clone()),
        Some(axum::Extension(auth.clone())),
        axum::Json(routes::CreatePlanRequest {
            mode: Some("seal".to_string()),
            target_group_id: world.target_group,
            seeds: routes::PlanSeeds {
                ids: Some(routes::SeedIds {
                    claims: seeds.to_vec(),
                }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: None,
            pad_to: Some(i32::try_from(PAD_TO).unwrap()),
        }),
    )
    .await
    .expect("create a seal plan");
    assert_eq!(status, axum::http::StatusCode::CREATED);
    assert_eq!(preview.0.mode, "seal");
    // §6.5.4 requires the preview to say what a seal destroys BEFORE the admin
    // clicks. A seal plan whose side_effects block is silent about the deleted
    // extractions is a consent the operator did not give.
    let effects = &preview.0.side_effects;
    assert!(
        effects
            .destroys_derived_rows
            .is_some_and(|t| t.contains(&"entity_mentions")),
        "the seal preview must name the derived tables it destroys"
    );
    let lost = effects
        .reversibility
        .expect("the seal preview must say what an unseal does not bring back");
    for needle in [
        "from its match candidates and from the edges the matcher wrote",
        "loses its signature too",
    ] {
        assert!(lost.contains(needle), "{needle:?}: {lost}");
    }
    // Ruling R-5: the seal KEEPS an outsider's (writer-owned) challenge,
    // unencrypted, so the preview must say so rather than list `challenges`
    // as destroyed and nothing more.
    assert_eq!(
        effects.keeps_writer_owned_rows,
        Some(routes::SEAL_KEEPS),
        "the seal preview must name the tables whose writer-owned rows the seal keeps"
    );
    let kept = effects
        .kept_rows
        .expect("the seal preview must say what the kept rows are");
    for needle in [
        "challenge",
        "NOT encrypted",
        "plaintext",
        "read the sealed claim",
    ] {
        assert!(
            kept.contains(needle),
            "the kept-rows sentence must say {needle:?}: {kept}"
        );
    }
    let blanked = effects
        .blanks_resolutions
        .expect("the seal preview must say which resolutions lose their words");
    for needle in [
        "whatever group",
        "the losing claim when that challenge was accepted, the upheld one when it was rejected",
        "goes with that claim only",
        "its labels but for the server's own two (resolution and telemetry)",
        "stay in plaintext, readable to that side's readers",
    ] {
        assert!(blanked.contains(needle), "{needle:?}: {blanked}");
    }
    let stays = effects
        .stays_plaintext
        .expect("the seal preview must say what stays in plaintext")
        .join("\n");
    for needle in [
        "a former group of the claim still holds",
        "properties that the edges to and from a sealed claim have",
        "except the cross-source matcher's words on the edges it wrote that end at the claim",
        "provenance-log rows about those edges",
        "An edge that a caller adds after the seal keeps of its properties only listed keys",
        "the edge of a promoted match candidate also keeps its source, verdict and scores",
        "An edge that arrives while the seal is being written keeps its words, readable only to \
         the claim's group",
        "evidence type and locality tag",
        "the reason given when one was retracted before the seal",
        "evidence is added without text",
        "evidence with text is refused until the claim is unsealed",
        "is not searched for",
        "audit record of an admin edit made before the seal keeps the claim's labels and properties",
        "readable to the admin who made it and to instance admins",
    ] {
        assert!(stays.contains(needle), "{needle:?}: {stays}");
    }
    let clusters = effects
        .deletes_clusters
        .expect("the seal preview must say that whole clusters go");
    for needle in ["every member", "outside this plan included"] {
        assert!(clusters.contains(needle), "{needle:?}: {clusters}");
    }

    let plan = preview.0.plan_id;
    let scoped = fx::scoped(pool).await;
    let correlation = fx::dispatch(pool, world, plan, "applying").await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply the restrict pass");
    assert_eq!(
        fx::plan_state(pool, plan).await,
        "applied",
        "restrict first, then seal: 081 refuses to seal a still-public claim"
    );
    plan
}

/// Fetch a manifest page and turn it into a commit body.
///
/// This is `epigraph-privatize seal`, inlined.
async fn seal_body(manifest: &routes::SealManifest) -> routes::SealCommitRequest {
    let epoch = u32::try_from(manifest.epoch).unwrap();
    let epoch_key = epigraph_crypto::derive_epoch_key(&BASE_KEY, epoch);
    let pad_to = u32::try_from(manifest.pad_to).unwrap();

    let seal = |plaintext: &[u8], id: Uuid, tag: FieldTag| -> Vec<u8> {
        let padded = pad(plaintext, pad_to).expect("pad");
        encrypt_content(&padded, &epoch_key, id, epoch, tag)
            .expect("encrypt")
            .to_bytes()
    };

    routes::SealCommitRequest {
        manifest_digest: manifest.manifest_digest.clone(),
        epoch: manifest.epoch,
        items: manifest
            .items
            .iter()
            .map(|item| {
                let content_ct = seal(item.content.as_bytes(), item.claim_id, FieldTag::Content);
                routes::SealCommitEntry {
                    claim_id: item.claim_id,
                    content_hash_b64: b64(blake3::hash(&content_ct).as_bytes()),
                    content_ct_b64: b64(&content_ct),
                    labels_ct_b64: b64(&seal(
                        serde_json::to_vec(&item.labels).unwrap().as_slice(),
                        item.claim_id,
                        FieldTag::Labels,
                    )),
                    properties_ct_b64: b64(&seal(
                        serde_json::to_vec(&item.properties).unwrap().as_slice(),
                        item.claim_id,
                        FieldTag::Properties,
                    )),
                    versions: item
                        .versions
                        .iter()
                        .map(|v| routes::CommitVersion {
                            id: v.id,
                            ct_b64: b64(&seal(
                                v.content.as_bytes(),
                                v.id,
                                FieldTag::VersionContent,
                            )),
                        })
                        .collect(),
                    evidence: item
                        .evidence
                        .iter()
                        .map(|e| routes::CommitEvidence {
                            id: e.id,
                            ct_b64: b64(&seal(
                                serde_json::to_vec(&e.raw_content).unwrap().as_slice(),
                                e.id,
                                FieldTag::EvidenceContent,
                            )),
                            props_ct_b64: b64(&seal(
                                serde_json::to_vec(&e.properties).unwrap().as_slice(),
                                e.id,
                                FieldTag::EvidenceProperties,
                            )),
                        })
                        .collect(),
                }
            })
            .collect(),
    }
}

async fn fetch_seal_manifest(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
) -> Result<routes::SealManifest, ApiError> {
    fetch_seal_manifest_page(pool, world, plan, None, None).await
}

/// One page of a plan's seal manifest, at an explicit cursor and limit.
///
/// The un-paged helper above delegates here, so the paging test and the six
/// single-page tests drive the SAME call rather than two arrangements of it.
async fn fetch_seal_manifest_page(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
    cursor: Option<Uuid>,
    limit: Option<i64>,
) -> Result<routes::SealManifest, ApiError> {
    let query = routes::ManifestQuery {
        cursor,
        limit,
        reseal_opened_only: false,
    };
    query_seal_manifest(pool, world, plan, query).await
}

async fn query_seal_manifest(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
    query: routes::ManifestQuery,
) -> Result<routes::SealManifest, ApiError> {
    let state = fx::signing_state(pool).await;
    routes::seal_manifest(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::extract::Query(query),
    )
    .await
    .map(|json| json.0)
}

async fn post_seal_commit(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
    body: routes::SealCommitRequest,
) -> Result<routes::CommitResponse, ApiError> {
    let state = fx::signing_state(pool).await;
    routes::seal_commit(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::Json(body),
    )
    .await
    .map(|json| json.0)
}

// =========================================================================

/// The whole ceremony, both directions, through the routes.
#[sqlx::test(migrations = "../../migrations")]
async fn the_seal_ceremony_round_trips_through_its_own_routes(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let plaintext = "a confidential result about a catalyst";
    let claim = seed_subject(&pool, &world, plaintext).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    // --- seal ---
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    assert_eq!(manifest.items.len(), 1);
    assert_eq!(
        manifest.items[0].content, plaintext,
        "the manifest is the one response that carries plaintext, and it must carry the WHOLE \
         plaintext or the commit that follows it seals a subset"
    );
    assert_eq!(manifest.items[0].versions.len(), 1);
    assert_eq!(manifest.items[0].evidence.len(), 1);
    assert_eq!(manifest.pad_to, i32::try_from(PAD_TO).unwrap());

    let body = seal_body(&manifest).await;
    let resp = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect("seal commit");
    assert_eq!(resp.committed, 1);
    assert_eq!(resp.already_done, 0);

    let sealed_content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read the sealed claim");
    assert_eq!(sealed_content, format!("[sealed:x{}]", claim.simple()));

    // The manifest read is DUAL-LOGGED — §6.5.6 requires both, and neither
    // substitutes for the other: `security_events` is principal-keyed and
    // `privatization_audit` is plan-keyed.
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'plan.seal_manifest' \
           AND agent_id = $1",
    )
    .bind(world.actor)
    .fetch_one(&pool)
    .await
    .expect("count security events");
    assert_eq!(events, 1);
    let actions = fx::audit_actions(&pool, plan).await;
    assert!(actions.contains(&"plan.seal_manifest".to_string()));
    assert!(actions.contains(&"item.seal".to_string()));

    // --- unseal ---
    let state = fx::split_state(&pool).await;
    let unseal = routes::unseal_manifest(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::extract::Query(routes::ManifestQuery {
            cursor: None,
            limit: None,
            reseal_opened_only: false,
        }),
    )
    .await
    .expect("unseal manifest")
    .0;
    assert_eq!(unseal.items.len(), 1);

    let entry = &unseal.items[0];
    let epoch = u32::try_from(entry.epoch).unwrap();
    let epoch_key = epigraph_crypto::derive_epoch_key(&BASE_KEY, epoch);
    let open = |ct_b64: &str, id: Uuid, tag: FieldTag| -> Vec<u8> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(ct_b64)
            .expect("base64");
        let payload = EncryptedPayload::from_bytes(&bytes).expect("payload");
        let padded = decrypt_content(&payload, &epoch_key, id, epoch, tag).expect("decrypt");
        unpad(&padded, u32::try_from(entry.pad_to).unwrap()).expect("unpad")
    };

    let recovered = String::from_utf8(open(
        &entry.content_ct_b64,
        entry.claim_id,
        FieldTag::Content,
    ))
    .unwrap();
    assert_eq!(
        recovered, plaintext,
        "the ceremony must round-trip the plaintext, or the seal is a delete"
    );

    let commit = routes::UnsealCommitRequest {
        reseal: false,
        items: vec![routes::UnsealCommitEntry {
            claim_id: entry.claim_id,
            epoch: entry.epoch,
            ciphertext_digest: entry.ciphertext_digest.clone(),
            content_hash_b64: b64(blake3::hash(recovered.as_bytes()).as_bytes()),
            content: recovered.clone(),
            labels: serde_json::from_slice(&open(
                entry.labels_ct_b64.as_deref().unwrap(),
                entry.claim_id,
                FieldTag::Labels,
            ))
            .unwrap(),
            properties: serde_json::from_slice(&open(
                entry.properties_ct_b64.as_deref().unwrap(),
                entry.claim_id,
                FieldTag::Properties,
            ))
            .unwrap(),
            versions: entry
                .versions
                .iter()
                .map(|v| routes::UnsealCommitVersionEntry {
                    id: v.id,
                    content: String::from_utf8(open(&v.ct_b64, v.id, FieldTag::VersionContent))
                        .unwrap(),
                })
                .collect(),
            evidence: entry
                .evidence
                .iter()
                .map(|e| routes::UnsealCommitEvidenceEntry {
                    id: e.id,
                    raw_content: serde_json::from_slice(&open(
                        &e.ct_b64,
                        e.id,
                        FieldTag::EvidenceContent,
                    ))
                    .unwrap(),
                    properties: serde_json::from_slice(&open(
                        &e.props_ct_b64,
                        e.id,
                        FieldTag::EvidenceProperties,
                    ))
                    .unwrap(),
                })
                .collect(),
        }],
    };

    let resp = routes::unseal_commit(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::Json(commit),
    )
    .await
    .expect("unseal commit")
    .0;
    assert_eq!(resp.committed, 1);

    let (content, ciphertext_rows): (String, i64) = sqlx::query_as(
        "SELECT c.content, \
                (SELECT count(*) FROM claim_encryption ce WHERE ce.claim_id = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the unsealed claim");
    assert_eq!(content, plaintext);
    assert_eq!(ciphertext_rows, 0);

    // ops F14: the vector was destroyed by the seal, so unseal must ASK for it
    // back rather than leaving the claim to the un-prioritised backfill.
    //
    // THE PAYLOAD IS EXTERNALLY TAGGED. `EpiGraphJob` carries no serde tag
    // attribute, so `EmbeddingGeneration { claim_id }` serialises as
    // `{"EmbeddingGeneration": {"claim_id": "…"}}` and NOT as a flat object with
    // a top-level `claim_id`. FINAL-PLAN §6.5.4's audit clause reads
    // `payload->>'claim_id'`, which matches nothing on that shape; the CLAUDE.md
    // clause is written against the real one and this assertion is what pins the
    // two together.
    let jobs: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM jobs WHERE job_type = 'embedding_generation' \
           AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("read embedding jobs");
    assert_eq!(
        jobs.len(),
        1,
        "unseal-commit enqueues one embedding job per claim; jobs = {jobs:?}"
    );
}

/// A real agent row whose `public_key` is `signer`'s.
async fn keyed_agent(pool: &PgPool, signer: &epigraph_crypto::AgentSigner) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system') RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(signer.public_key().to_vec())
    .fetch_one(pool)
    .await
    .expect("seed a keyed agent")
}

fn v1_verifies(
    key: &epigraph_crypto::AgentSigner,
    digest: &[u8],
    signature: Option<&Vec<u8>>,
) -> bool {
    let Some(signature) = signature else {
        return false;
    };
    epigraph_crypto::SignatureVerifier::verify_entity(
        &key.public_key(),
        epigraph_crypto::SignedEntity::Claim,
        &digest.try_into().expect("a 32-byte digest"),
        &signature
            .as_slice()
            .try_into()
            .expect("a 64-byte signature"),
    )
    .expect("a valid public key")
        == Some(epigraph_crypto::SignatureScheme::V1)
}

/// Backlog aa366aa6, through the routes: `seal-commit` re-signs the sealed
/// claim with the API's own signing key (the one `AppState::edge_signer`
/// holds) over the ciphertext digest, and `unseal-commit` puts the original
/// signature and signer back byte for byte.
#[sqlx::test(migrations = "../../migrations")]
async fn seal_commit_resigns_with_the_api_key_and_unseal_commit_restores_the_original(
    pool: PgPool,
) {
    use epigraph_crypto::{AgentSigner, SignedEntity};

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let plaintext = "a confidential result about a signed catalyst";
    let claim = seed_subject(&pool, &world, plaintext).await;

    // The original: a real v1 signature over BLAKE3 of the plaintext.
    let author_key = AgentSigner::generate();
    let author_signer = keyed_agent(&pool, &author_key).await;
    let plain_digest = *blake3::hash(plaintext.as_bytes()).as_bytes();
    let original = author_key
        .sign_entity(SignedEntity::Claim, &plain_digest)
        .to_vec();
    sqlx::query(
        "UPDATE claims SET content_hash = $2, signature = $3, signer_id = $4 WHERE id = $1",
    )
    .bind(claim)
    .bind(plain_digest.to_vec())
    .bind(&original)
    .bind(author_signer)
    .execute(&pool)
    .await
    .expect("sign the claim");

    let server = AgentSigner::generate();
    let server_id = keyed_agent(&pool, &server).await;
    let signer = std::sync::Arc::new(epigraph_api::edge_signer::ApiEdgeSigner::new(
        AgentSigner::from_bytes(&server.secret_key()).expect("copy the server key"),
        server_id,
    ));
    let state = fx::split_state(&pool).await.with_edge_signer(Some(signer));
    let viewer = || async {
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        )
    };

    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let body = seal_body(&manifest).await;
    let resp = routes::seal_commit(
        viewer().await,
        axum::extract::State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::Json(body),
    )
    .await
    .expect("seal commit")
    .0;
    assert_eq!(resp.committed, 1);

    let (hash, signature, signer_id): (Vec<u8>, Option<Vec<u8>>, Option<Uuid>) =
        sqlx::query_as("SELECT content_hash, signature, signer_id FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the sealed claim");
    assert_ne!(hash, plain_digest.to_vec(), "CALIBRATION: the digest moved");
    assert!(
        v1_verifies(&server, &hash, signature.as_ref()),
        "seal-commit must sign the sealed claim with the API key over the ciphertext digest"
    );
    assert_eq!(signer_id, Some(server_id));
    let stash: (Option<Vec<u8>>, Option<Uuid>) = sqlx::query_as(
        "SELECT pre_seal_signature, pre_seal_signer_id FROM claim_encryption WHERE claim_id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the stash");
    assert_eq!(stash, (Some(original.clone()), Some(author_signer)));

    let unseal = fetch_unseal_manifest(&pool, &world, plan).await;
    let commit = routes::UnsealCommitRequest {
        reseal: false,
        items: unseal.items.iter().map(unseal_entry).collect(),
    };
    let resp = routes::unseal_commit(
        viewer().await,
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::Json(commit),
    )
    .await
    .expect("unseal commit")
    .0;
    assert_eq!(resp.committed, 1);

    let (hash, signature, signer_id): (Vec<u8>, Option<Vec<u8>>, Option<Uuid>) =
        sqlx::query_as("SELECT content_hash, signature, signer_id FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the unsealed claim");
    assert_eq!(
        (hash.clone(), signature.clone(), signer_id),
        (plain_digest.to_vec(), Some(original), Some(author_signer)),
        "unseal-commit restores the original signature and signer byte for byte"
    );
    assert!(v1_verifies(&author_key, &hash, signature.as_ref()));
}

/// `evidence.source_url` is sealed plaintext too, and it comes back on unseal.
///
/// Before backlog 43ab8c73 every writer bound NULL to the column, so a seal that
/// encrypted only `raw_content` and `properties` left nothing behind. Writers
/// now store the URL there, so the seal must carry it in the ciphertext (the
/// manifest folds it into the encrypted properties), NULL the column, and the
/// unseal must split it back out. Played through the routes, encrypting and
/// decrypting exactly as the client does, because the fold lives in the
/// manifest the client is served and a repository-level test that built its
/// own payload would not exercise it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_evidence_url_is_sealed_with_its_row_and_restored_on_unseal(pool: PgPool) {
    use epigraph_db::repos::privatization::SEALED_EVIDENCE_SOURCE_URL_KEY;

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a confidential result with a link").await;
    let url = format!("https://example.org/sealed/{}", Uuid::new_v4().simple());
    sqlx::query("UPDATE evidence SET source_url = $2 WHERE claim_id = $1")
        .bind(claim)
        .bind(&url)
        .execute(&pool)
        .await
        .expect("give the evidence a URL");
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    assert_eq!(manifest.items[0].evidence.len(), 1);
    assert_eq!(
        manifest.items[0].evidence[0].properties[SEALED_EVIDENCE_SOURCE_URL_KEY],
        serde_json::json!(url),
        "the manifest must hand the client the URL inside the properties it encrypts, or \
         the seal can only destroy it"
    );
    let body = seal_body(&manifest).await;
    let resp = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect("seal commit");
    assert_eq!(resp.committed, 1);

    let sealed: Vec<(Option<String>, serde_json::Value)> =
        sqlx::query_as("SELECT source_url, properties FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("read the sealed evidence");
    assert_eq!(
        sealed,
        vec![(None, serde_json::json!({}))],
        "a sealed evidence row keeps its URL in plaintext"
    );

    unseal_through_routes(&pool, &world, plan, 1).await;

    let (source_url, properties): (Option<String>, serde_json::Value) =
        sqlx::query_as("SELECT source_url, properties FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the unsealed evidence");
    assert_eq!(
        source_url.as_deref(),
        Some(url.as_str()),
        "unseal must restore the URL the seal took out of the column"
    );
    assert!(
        properties.get(SEALED_EVIDENCE_SOURCE_URL_KEY).is_none(),
        "the carrier key is the seal's, not the row's; unseal must strip it, got {properties}"
    );
}

/// The seal deletes the per-space vectors of the evidence it seals (migration
/// 449, backlog 770e32e0): a vector computed from the plaintext does not
/// outlive it. Without the delete, 449's commit-time check aborts the seal.
#[sqlx::test(migrations = "../../migrations")]
async fn the_seal_deletes_its_evidences_per_space_vectors(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a confidential figure").await;
    let bystander = seed_subject(&pool, &world, "a figure outside the plan").await;
    for id in [claim, bystander] {
        let rows = sqlx::query(
            "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
             SELECT e.id, '7275ad55-8832-471a-a56d-3ffe62e04846', $2::vector \
               FROM evidence e WHERE e.claim_id = $1",
        )
        .bind(id)
        .bind(format!("[{}]", vec!["0.5"; 1024].join(",")))
        .execute(&pool)
        .await
        .expect("give the evidence a vector");
        assert_eq!(rows.rows_affected(), 1);
    }
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;

    let left: Vec<Uuid> = sqlx::query_scalar(
        "SELECT e.claim_id FROM evidence_embeddings v JOIN evidence e ON e.id = v.evidence_id",
    )
    .fetch_all(&pool)
    .await
    .expect("read the vectors left");
    assert_eq!(
        left,
        vec![bystander],
        "only the sealed evidence loses its vector"
    );
}

/// The seal waits for a vector writer that has not committed, and still leaves
/// no vector. The DELETE has to come AFTER the UPDATE that blanks the evidence
/// row: that UPDATE is what waits, and a DELETE run before it would not see the
/// writer's row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_beside_an_uncommitted_vector_leaves_none(pool: PgPool) {
    const VECTOR: &str = "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
         SELECT e.id, s.id, array_fill(0.5::real, ARRAY[s.dimension])::vector \
           FROM evidence e \
           JOIN embedding_spaces s ON s.id = '7275ad55-8832-471a-a56d-3ffe62e04846' \
          WHERE e.claim_id = $1";
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a racing figure").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let body = seal_body(&manifest).await;

    let mut writer = pool.begin().await.expect("begin the vector writer");
    let wrote = sqlx::query(VECTOR)
        .bind(claim)
        .execute(&mut *writer)
        .await
        .expect("a vector, uncommitted");
    assert_eq!(wrote.rows_affected(), 1);

    let seal = post_seal_commit(&pool, &world, plan, body);
    tokio::pin!(seal);
    let mut waited = false;
    for _ in 0..500 {
        // Polls the seal and the lock table in turn.
        if let Ok(done) =
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut seal).await
        {
            panic!(
                "the seal did not wait for the vector writer: {:?}",
                done.map(|r| r.committed)
            );
        }
        waited = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(&pool)
        .await
        .expect("read pg_stat_activity");
        if waited {
            break;
        }
    }
    assert!(waited, "the seal never reached a lock");
    writer.commit().await.expect("the vector commits first");
    let sealed = in_time("the seal, once the vector committed", seal)
        .await
        .expect("the seal then succeeds");
    assert_eq!(sealed.committed, 1);

    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM evidence_embeddings")
        .fetch_one(&pool)
        .await
        .expect("count vectors");
    assert_eq!(left, 0, "sealed evidence kept its vector");
    let late = sqlx::query(VECTOR).bind(claim).execute(&pool).await;
    assert!(
        format!("{late:?}").contains("SEALED"),
        "a later vector is refused: {late:?}"
    );
}

/// A sealed evidence row's `content_hash` is no longer a digest of its body,
/// and unseal puts the original digest back (backlog 12b68201). Scoped to the
/// column: a signature made over the pre-seal digest is a separate residual.
///
/// The seal replaced `raw_content` with a sentinel and left `content_hash` as
/// the digest of the plaintext. Anyone who can read the row, or whose evidence
/// write on the claim collides with it, can confirm a guessed body against
/// that digest. So the seal stores a per-row sentinel digest instead: unequal
/// to the original, and unequal between two sealed rows whose bodies are the
/// same. Unseal restores the original digest exactly, including the
/// caller-supplied digest of a body-less (external) row, which no server-side
/// recomputation could rebuild.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_evidence_digest_is_not_its_bodys_and_unseal_restores_it(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let first = seed_subject(&pool, &world, "a first confidential result").await;
    let second = seed_subject(&pool, &world, "a second confidential result").await;
    let both = vec![first, second];

    // The same body on both claims, with its real digest.
    let shared = format!("one confidential body on two claims {}", Uuid::new_v4());
    let shared_digest = blake3::hash(shared.as_bytes()).as_bytes().to_vec();
    sqlx::query("UPDATE evidence SET raw_content = $2, content_hash = $3 WHERE claim_id = ANY($1)")
        .bind(&both)
        .bind(&shared)
        .bind(&shared_digest)
        .execute(&pool)
        .await
        .expect("give both evidence rows the same body");
    // External evidence: no body, and a digest only the caller could supply.
    let external = blake3::hash(format!("external artefact {}", Uuid::new_v4()).as_bytes())
        .as_bytes()
        .to_vec();
    let bodiless: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, 'document', $2, NULL) RETURNING id",
    )
    .bind(first)
    .bind(&external)
    .fetch_one(&pool)
    .await
    .expect("seed body-less evidence");

    let digests = |pool: PgPool, both: Vec<Uuid>| async move {
        sqlx::query_as::<_, (Uuid, Vec<u8>, Option<String>)>(
            "SELECT id, content_hash, raw_content FROM evidence \
              WHERE claim_id = ANY($1) ORDER BY id",
        )
        .bind(&both)
        .fetch_all(&pool)
        .await
        .expect("read evidence digests")
    };
    let before = digests(pool.clone(), both.clone()).await;
    assert_eq!(
        before.len(),
        3,
        "fixture: two shared-body rows and one body-less row"
    );

    let plan = applied_seal_plan(&pool, &world, &[first, second]).await;
    seal_through_routes(&pool, &world, plan, 2).await;

    let sealed = digests(pool.clone(), both.clone()).await;
    for ((id, original, _), (_, now, _)) in before.iter().zip(&sealed) {
        assert_eq!(now.len(), 32, "evidence_content_hash_length");
        assert_ne!(
            now, original,
            "sealed evidence {id} still carries its pre-seal digest, which confirms a \
             guessed body (or a guessed external artefact)"
        );
    }
    let shared_sealed: Vec<&Vec<u8>> = sealed
        .iter()
        .filter(|(id, ..)| *id != bodiless)
        .map(|(_, h, _)| h)
        .collect();
    assert_eq!(shared_sealed.len(), 2);
    assert_ne!(
        shared_sealed[0], shared_sealed[1],
        "two sealed rows with the same body must not share a digest"
    );
    assert!(
        !shared_sealed.contains(&&shared_digest),
        "no sealed row may hold BLAKE3 of its body"
    );

    unseal_through_routes(&pool, &world, plan, 2).await;

    let restored = digests(pool.clone(), both.clone()).await;
    assert_eq!(
        restored, before,
        "unseal restores every row's original digest and body, including the body-less \
         row's caller-supplied digest and its NULL body"
    );
    let carriers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence WHERE claim_id = ANY($1) AND properties ? '$sealed_content_hash'",
    )
    .bind(&both)
    .fetch_one(&pool)
    .await
    .expect("count carrier keys");
    assert_eq!(carriers, 0, "the carrier key is the seal's, not the row's");
}

/// Evidence row `id`'s `(owner_group_id, writer_owned, raw_content,
/// content_hash, sealed)`, where `sealed` is "has an `evidence_encryption` row".
async fn evidence_state(pool: &PgPool, id: Uuid) -> (Uuid, bool, Option<String>, Vec<u8>, bool) {
    sqlx::query_as(
        "SELECT e.owner_group_id, e.writer_owned, e.raw_content, e.content_hash, \
                EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id) \
           FROM evidence e WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read evidence state")
}

/// Evidence on `claim` with `body`, as the harness superuser.
async fn seed_body(pool: &PgPool, claim: Uuid, body: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id) \
         VALUES ($1, 'document', $2, $3) RETURNING id",
    )
    .bind(blake3::hash(body.as_bytes()).as_bytes().as_slice())
    .bind(body)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("seed evidence")
}

/// Evidence on `claim` with `body`, held by `group` the way the operator `hide`
/// holds a row: a visibility pin (migration 110), then owner and visibility.
async fn seed_held_body(pool: &PgPool, claim: Uuid, group: Uuid, body: &str) -> Uuid {
    let id = seed_body(pool, claim, body).await;
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: held by another group')",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .expect("pin the held row");
    sqlx::query("UPDATE evidence SET owner_group_id = $2, visibility = 'group' WHERE id = $1")
        .bind(id)
        .bind(group)
        .execute(pool)
        .await
        .expect("hold the row in the other group");
    id
}

/// A seal encrypts and blanks only the evidence its claim's OWNER holds
/// (operator ruling R-78: "evidence can bear on multiple claims").
///
/// Another group's row sits on the subject before the plan applies, held there
/// the way the operator `hide` holds one (a visibility pin, then owner and
/// visibility). Pinned evidence keeps its owner through the restrict (migration
/// 110), so at seal time it is not the claim owner's, and the seal must leave
/// it exactly as it was: its body, its digest, no ciphertext row. The manifest,
/// the commit's TCB shape and the mutation agree on that, or the commit's
/// digest check would refuse. Unseal leaves it as it was too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_encrypts_only_the_claim_owners_evidence(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject with foreign evidence").await;
    let (_other, other_group) = viewer_fixture::seed_agent_with_group(&pool, "r78-other").await;
    let held_body = format!("another group's evidence on this claim {}", Uuid::new_v4());
    let held = seed_held_body(&pool, claim, other_group, &held_body).await;

    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let held_before = evidence_state(&pool, held).await;
    assert_eq!(
        (held_before.0, held_before.1),
        (other_group, false),
        "fixture: the pinned row keeps its owner through the restrict"
    );

    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let served: Vec<Uuid> = manifest.items[0].evidence.iter().map(|e| e.id).collect();
    assert!(
        !served.contains(&held),
        "the manifest hands another group's evidence to the sealing client: {served:?}"
    );
    assert!(!served.is_empty(), "the claim owner's own row is served");
    let body = seal_body(&manifest).await;
    let resp = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect("seal commit");
    assert_eq!(resp.committed, 1);
    for id in &served {
        assert!(
            evidence_state(&pool, *id).await.4,
            "the claim owner's row {id} has a ciphertext row"
        );
    }

    assert_eq!(
        evidence_state(&pool, held).await,
        held_before,
        "the seal must leave another group's evidence exactly as it was: owner, body, \
         digest, and no ciphertext row"
    );
    unseal_through_routes(&pool, &world, plan, 1).await;
    assert_eq!(evidence_state(&pool, held).await, held_before);
}

/// A writer's public evidence row ON the narrowing claim follows that claim
/// into the seal (operator ruling R-101, "ship A5 as built").
///
/// Evidence rows are per claim: this row is the claim's own copy of what the
/// writer recorded. When the claim narrows, migration 168's
/// `epigraph_propagate_tenancy` (writer-owned arm) moves the row onto the
/// claim's group, so by seal time it IS the claim owner's (ruling R-78's
/// predicate covers it), the seal encrypts it with the claim, and unseal
/// restores it. The same body on another public claim is that claim's own row
/// and stays public:
/// [`the_same_body_on_another_public_claim_stays_public_through_the_seal`].
#[sqlx::test(migrations = "../../migrations")]
async fn r101_a_writers_evidence_on_the_narrowing_claim_follows_it_into_the_seal(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject with a writer's evidence").await;
    let (_writer, writer_group) = viewer_fixture::seed_agent_with_group(&pool, "r78-writer").await;

    let writer_body = format!("a writer's own public evidence {}", Uuid::new_v4());
    let written = seed_body(&pool, claim, &writer_body).await;
    sqlx::query("UPDATE evidence SET owner_group_id = $2, writer_owned = true WHERE id = $1")
        .bind(written)
        .bind(writer_group)
        .execute(&pool)
        .await
        .expect("make the row the writer's");

    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let written_before = evidence_state(&pool, written).await;
    assert_eq!(
        (written_before.0, written_before.1),
        (world.target_group, false),
        "R-101: the claim's own row followed the claim when it narrowed (168)"
    );

    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let served: Vec<Uuid> = manifest.items[0].evidence.iter().map(|e| e.id).collect();
    assert!(
        served.contains(&written),
        "R-101: the re-owned row is the claim owner's, so the manifest serves it"
    );
    let body = seal_body(&manifest).await;
    let resp = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect("seal commit");
    assert_eq!(resp.committed, 1);
    let written_sealed = evidence_state(&pool, written).await;
    assert!(
        written_sealed.4,
        "R-101: the claim's own row is sealed with it"
    );
    assert_ne!(
        written_sealed.2.as_deref(),
        Some(writer_body.as_str()),
        "and keeps no plaintext"
    );

    unseal_through_routes(&pool, &world, plan, 1).await;
    let written_after = evidence_state(&pool, written).await;
    assert_eq!(written_after.2.as_deref(), Some(writer_body.as_str()));
    assert_eq!(
        written_after.3,
        blake3::hash(writer_body.as_bytes()).as_bytes().to_vec()
    );
    assert!(!written_after.4);
}

/// Evidence row `id`'s `(owner_group_id, writer_owned, visibility, raw_content,
/// content_hash, sealed)`, where `sealed` is "has an `evidence_encryption` row".
async fn evidence_tenancy(
    pool: &PgPool,
    id: Uuid,
) -> (Uuid, bool, String, Option<String>, Vec<u8>, bool) {
    sqlx::query_as(
        "SELECT e.owner_group_id, e.writer_owned, e.visibility::text, e.raw_content, \
                e.content_hash, \
                EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id) \
           FROM evidence e WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read evidence tenancy")
}

/// Public evidence supporting a public claim stays public when the SAME body
/// on another claim is privatized and sealed (operator ruling R-101).
///
/// One writer records one body on two public claims, so each claim holds its
/// own row with the same digest. Claim A is restricted and sealed; claim B is
/// not in the plan. A's copy follows A (R-101: narrowed by 168, served, sealed,
/// its digest replaced). B's copy must stay exactly as written through the
/// restrict, the seal and the unseal: the writer's, writer-owned, `public`,
/// its body and digest intact, no ciphertext row, and readable by an
/// unstamped application-role session that cannot read A's copy.
#[sqlx::test(migrations = "../../migrations")]
async fn the_same_body_on_another_public_claim_stays_public_through_the_seal(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim_a = seed_subject(&pool, &world, "a subject the plan privatizes").await;
    let claim_b =
        viewer_fixture::seed_public_claim(&pool, world.actor, "another public claim").await;
    let world_group = viewer_fixture::world_group(&pool).await;
    let (_writer, writer_group) = viewer_fixture::seed_agent_with_group(&pool, "r101-writer").await;

    let body = format!("one public body on two claims {}", Uuid::new_v4());
    let digest = blake3::hash(body.as_bytes()).as_bytes().to_vec();
    let on_a = seed_body(&pool, claim_a, &body).await;
    let on_b = seed_body(&pool, claim_b, &body).await;
    sqlx::query("UPDATE evidence SET owner_group_id = $2, writer_owned = true WHERE id = ANY($1)")
        .bind(vec![on_a, on_b])
        .bind(writer_group)
        .execute(&pool)
        .await
        .expect("make both rows the writer's");

    let b_written = evidence_tenancy(&pool, on_b).await;
    assert_eq!(
        b_written,
        (
            writer_group,
            true,
            "public".to_string(),
            Some(body.clone()),
            digest.clone(),
            false
        ),
        "fixture: B's row is the writer's public copy of the body"
    );
    assert_eq!(
        evidence_tenancy(&pool, on_a).await.4,
        digest,
        "fixture: both copies carry the body's digest"
    );

    let plan = applied_seal_plan(&pool, &world, &[claim_a]).await;
    let a_restricted = evidence_tenancy(&pool, on_a).await;
    assert_eq!(
        (a_restricted.0, a_restricted.1),
        (world.target_group, false),
        "control: A's own copy followed A when it narrowed (168)"
    );
    assert_ne!(
        a_restricted.2, "public",
        "control: A's copy is no longer public"
    );
    assert_eq!(
        evidence_tenancy(&pool, on_b).await,
        b_written,
        "the restrict of claim A must leave claim B's copy of the body as written"
    );

    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let served: Vec<Uuid> = manifest
        .items
        .iter()
        .flat_map(|i| &i.evidence)
        .map(|e| e.id)
        .collect();
    assert!(
        served.contains(&on_a),
        "control: A's copy is served: {served:?}"
    );
    assert!(
        !served.contains(&on_b),
        "the manifest hands claim B's public evidence to the sealing client: {served:?}"
    );
    let commit = seal_body(&manifest).await;
    let resp = post_seal_commit(&pool, &world, plan, commit)
        .await
        .expect("seal commit");
    assert_eq!(resp.committed, 1);

    let a_sealed = evidence_tenancy(&pool, on_a).await;
    assert!(a_sealed.5, "control: A's copy has a ciphertext row");
    assert_ne!(
        a_sealed.4, digest,
        "control: A's copy no longer carries the body's digest"
    );
    assert_ne!(a_sealed.3.as_deref(), Some(body.as_str()));
    assert_eq!(
        evidence_tenancy(&pool, on_b).await,
        b_written,
        "sealing claim A must leave claim B's public copy as written: owner, writer_owned, \
         public, body, digest, and no ciphertext row"
    );
    let (b_visibility, b_owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(claim_b)
            .fetch_one(&pool)
            .await
            .expect("read claim B");
    assert_eq!((b_visibility.as_str(), b_owner), ("public", world_group));

    // Through the row-level policies: an unstamped application-role session
    // reads the public corpus only. It reads B's copy and not A's.
    let app = viewer_fixture::downgraded_pool(&pool, "epigraph_app").await;
    let readable: Vec<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, raw_content FROM evidence WHERE id = ANY($1) ORDER BY id")
            .bind(vec![on_a, on_b])
            .fetch_all(&app)
            .await
            .expect("read evidence as the application role");
    assert_eq!(
        readable,
        vec![(on_b, Some(body.clone()))],
        "an unstamped reader sees claim B's public copy of the body and not A's sealed copy"
    );

    unseal_through_routes(&pool, &world, plan, 1).await;
    assert_eq!(
        evidence_tenancy(&pool, on_b).await,
        b_written,
        "unsealing claim A must leave claim B's copy as written"
    );
    let a_unsealed = evidence_tenancy(&pool, on_a).await;
    assert_eq!(
        (
            a_unsealed.3.as_deref(),
            a_unsealed.4.as_slice(),
            a_unsealed.5
        ),
        (Some(body.as_str()), digest.as_slice(), false),
        "control: unseal restores A's copy"
    );
}

/// A commit that omits a TCB member is refused, and NOTHING is sealed.
///
/// The second half is the assertion that matters: §6.5.4's indictment of the
/// previous revision is not that it refused badly, it is that it succeeded
/// partially.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commit_missing_a_tcb_member_is_refused_and_seals_nothing(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let plaintext = "a subject with a version the commit will forget";
    let claim = seed_subject(&pool, &world, plaintext).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let mut body = seal_body(&manifest).await;
    assert_eq!(body.items[0].versions.len(), 1);
    body.items[0].versions.clear();

    let err = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect_err("a commit missing a claim_versions row must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("claim_versions")),
        "expected a refusal naming the uncovered table, got {err:?}"
    );

    let (content, ciphertext_rows): (String, i64) = sqlx::query_as(
        "SELECT c.content, \
                (SELECT count(*) FROM claim_encryption ce WHERE ce.claim_id = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the claim");
    assert_eq!(
        content, plaintext,
        "a refused commit must leave the plaintext exactly as it was; a partially applied seal \
         reports success over a row that is still readable"
    );
    assert_eq!(ciphertext_rows, 0);
}

/// Backlog e06b0444: a frozen item another group came to own after the plan
/// was applied is neither served by the manifest nor sealed by a commit.
///
/// The re-own is the real one a second group's restrict apply performs
/// (`restrict_claims_conn` moves a row whatever group holds it). Before this,
/// the manifest served that group's plaintext to the plan group's admin, and
/// the commit sealed it under the plan group's key (the maintenance
/// connection passes 232's owner binding). The claim the plan group still
/// owns is the calibration: it is served, and it seals once the foreign
/// item is left out of the commit.
#[sqlx::test(migrations = "../../migrations")]
async fn a_frozen_item_another_group_now_owns_is_neither_served_nor_sealed(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let kept_text = "a subject the plan group still owns";
    let moved_text = "a subject another group's restrict took after the apply";
    let kept = seed_subject(&pool, &world, kept_text).await;
    let moved = seed_subject(&pool, &world, moved_text).await;
    let plan = applied_seal_plan(&pool, &world, &[kept, moved]).await;

    let before = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let mut served: Vec<Uuid> = before.items.iter().map(|i| i.claim_id).collect();
    served.sort();
    let mut both = vec![kept, moved];
    both.sort();
    assert_eq!(
        served, both,
        "CALIBRATION: while the plan group owns both, both are served"
    );
    let stale_body = seal_body(&before).await;

    let (_other_actor, other_group) =
        viewer_fixture::seed_agent_with_group(&pool, "e06b-other").await;
    let mut conn = pool.acquire().await.expect("acquire");
    let moved_rows =
        epigraph_db::repos::privatization::PrivatizationRepository::restrict_claims_conn(
            &mut conn,
            &[moved],
            other_group,
        )
        .await
        .expect("another group's restrict apply");
    drop(conn);
    assert_eq!(moved_rows, vec![moved], "PREMISE: the re-own moved the row");

    let after = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest after the re-own");
    let served: Vec<Uuid> = after.items.iter().map(|i| i.claim_id).collect();
    assert_eq!(
        served,
        vec![kept],
        "the manifest must not serve a claim the plan's target group no longer owns"
    );
    assert!(
        after
            .items
            .iter()
            .all(|i| i.content != moved_text && i.versions.iter().all(|v| v.content != moved_text)),
        "the re-owned claim's plaintext must not be served"
    );

    let err = post_seal_commit(&pool, &world, plan, stale_body)
        .await
        .expect_err("a commit naming a claim another group owns must be refused");
    assert!(
        matches!(&err, ApiError::Conflict { reason } if reason.contains("not owned by the sealing group")),
        "expected a 409 naming the owner, got {err:?}"
    );
    let ciphertext_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = ANY($1)")
            .bind(&both)
            .fetch_one(&pool)
            .await
            .expect("count ciphertext rows");
    assert_eq!(
        ciphertext_rows, 0,
        "a refused commit seals nothing, the plan group's claim included"
    );
    let moved_content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(moved)
        .fetch_one(&pool)
        .await
        .expect("read the re-owned claim");
    assert_eq!(
        moved_content, moved_text,
        "the re-owned claim keeps its plaintext"
    );

    // CONTROL: the commit the fresh manifest describes seals the plan group's
    // own claim.
    let body = seal_body(&after).await;
    let done = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect("a commit of the plan group's own claim seals");
    assert_eq!(done.committed, 1);
}

/// A stale manifest digest is a 409, and it is stale because the TCB GREW.
///
/// This is the whole reason the digest is recomputed from the database rather
/// than compared against the manifest the server served: a version row inserted
/// after the manifest would otherwise keep its plaintext through a commit that
/// called itself complete.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_added_after_the_manifest_makes_the_commit_stale(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject that grows a version").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let body = seal_body(&manifest).await;

    // On the superuser pool: since migration 433 `claim_versions` is frozen
    // history and only a privileged session (or a maintenance-owned definer)
    // can add a row, which is the late writer this staleness check still covers.
    sqlx::query(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value, \
                                     created_by, visibility, owner_group_id) \
         SELECT $1, 2, 'a later revision', 0.8, $2, c.visibility, c.owner_group_id \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .bind(world.actor)
    .execute(&pool)
    .await
    .expect("insert a late version");

    let err = post_seal_commit(&pool, &world, plan, body)
        .await
        .expect_err("a commit against a TCB that has moved must be refused");
    assert!(
        matches!(&err, ApiError::Conflict { .. }),
        "expected a 409, got {err:?}"
    );

    let ciphertext_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(ciphertext_rows, 0);
}

/// `mode='seal'` with `pad_to = 0` is a 400 at the route, not a 500 from a
/// CHECK.
///
/// Migration 080's `pp_seal_needs_pad` is the real control and it is applied and
/// frozen; this asserts the route answers before the database has to, which is
/// also what settles §6.5.4's "`pad_to = 0` requires an explicit override":
/// there is no override to build.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unpadded_seal_is_refused_with_a_sentence(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "unpadded subject").await;
    let state = fx::split_state(&pool).await;

    let err = routes::create_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::Json(routes::CreatePlanRequest {
            mode: Some("seal".to_string()),
            target_group_id: world.target_group,
            seeds: routes::PlanSeeds {
                ids: Some(routes::SeedIds {
                    claims: vec![claim],
                }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: None,
            pad_to: Some(0),
        }),
    )
    .await
    .expect_err("mode=seal with pad_to=0 must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("pad_to")),
        "expected a 400 naming pad_to, got {err:?}"
    );
}

/// A manifest is refused before the plan has been applied.
///
/// Restrict first, then seal. Migration 081's `claim_encryption_no_public_sealed`
/// is the backstop and raises `42501`; this asserts the surface refuses earlier,
/// with a sentence, and — the part that matters — that it refuses on the PLAN's
/// state rather than discovering the problem one row at a time.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_manifest_is_refused_before_the_plan_is_applied(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "not yet restricted").await;
    let state = fx::split_state(&pool).await;

    let (_status, preview) = routes::create_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::Json(routes::CreatePlanRequest {
            mode: Some("seal".to_string()),
            target_group_id: world.target_group,
            seeds: routes::PlanSeeds {
                ids: Some(routes::SeedIds {
                    claims: vec![claim],
                }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: None,
            pad_to: Some(i32::try_from(PAD_TO).unwrap()),
        }),
    )
    .await
    .expect("create the plan");

    let err = fetch_seal_manifest(&pool, &world, preview.0.plan_id)
        .await
        .expect_err("a manifest for a plan that has not been applied must be refused");
    assert!(
        matches!(&err, ApiError::Conflict { reason } if reason.contains("applied")),
        "expected a 409 about the plan's state, got {err:?}"
    );

    // CALIBRATION: the claim really is still public, so the refusal is about
    // the ordering and not about an empty plan.
    let visibility: String = sqlx::query_scalar("SELECT visibility FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read visibility");
    assert_eq!(visibility, "public");
}

/// Seal a whole plan through the routes, and assert it sealed everything.
async fn seal_through_routes(pool: &PgPool, world: &fx::World, plan: Uuid, expect: usize) {
    let manifest = fetch_seal_manifest(pool, world, plan)
        .await
        .expect("seal manifest");
    assert_eq!(manifest.items.len(), expect);
    let body = seal_body(&manifest).await;
    let resp = post_seal_commit(pool, world, plan, body)
        .await
        .expect("seal commit");
    assert_eq!(resp.committed, expect);
}

/// One page of a plan's unseal manifest, through the route.
async fn fetch_unseal_manifest(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
) -> routes::UnsealManifest {
    fetch_unseal_manifest_page(pool, world, plan, None, None).await
}

/// One page of a plan's unseal manifest, at an explicit cursor and limit.
async fn fetch_unseal_manifest_page(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
    cursor: Option<Uuid>,
    limit: Option<i64>,
) -> routes::UnsealManifest {
    let state = fx::signing_state(pool).await;
    routes::unseal_manifest(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::extract::Query(routes::ManifestQuery {
            cursor,
            limit,
            reseal_opened_only: false,
        }),
    )
    .await
    .expect("unseal manifest")
    .0
}

/// The client's half of unseal: decrypt one manifest entry into a commit entry.
fn unseal_entry(entry: &routes::UnsealManifestEntry) -> routes::UnsealCommitEntry {
    let epoch = u32::try_from(entry.epoch).unwrap();
    let epoch_key = epigraph_crypto::derive_epoch_key(&BASE_KEY, epoch);
    let pad_to = u32::try_from(entry.pad_to).unwrap();
    let open = |ct_b64: &str, id: Uuid, tag: FieldTag| -> Vec<u8> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(ct_b64)
            .expect("base64");
        let payload = EncryptedPayload::from_bytes(&bytes).expect("payload");
        let padded = decrypt_content(&payload, &epoch_key, id, epoch, tag).expect("decrypt");
        unpad(&padded, pad_to).expect("unpad")
    };
    let content = String::from_utf8(open(
        &entry.content_ct_b64,
        entry.claim_id,
        FieldTag::Content,
    ))
    .unwrap();
    routes::UnsealCommitEntry {
        claim_id: entry.claim_id,
        epoch: entry.epoch,
        ciphertext_digest: entry.ciphertext_digest.clone(),
        content_hash_b64: b64(blake3::hash(content.as_bytes()).as_bytes()),
        content,
        labels: serde_json::from_slice(&open(
            entry.labels_ct_b64.as_deref().unwrap(),
            entry.claim_id,
            FieldTag::Labels,
        ))
        .unwrap(),
        properties: serde_json::from_slice(&open(
            entry.properties_ct_b64.as_deref().unwrap(),
            entry.claim_id,
            FieldTag::Properties,
        ))
        .unwrap(),
        versions: entry
            .versions
            .iter()
            .map(|v| routes::UnsealCommitVersionEntry {
                id: v.id,
                content: String::from_utf8(open(&v.ct_b64, v.id, FieldTag::VersionContent))
                    .unwrap(),
            })
            .collect(),
        evidence: entry
            .evidence
            .iter()
            .map(|e| routes::UnsealCommitEvidenceEntry {
                id: e.id,
                raw_content: serde_json::from_slice(&open(
                    &e.ct_b64,
                    e.id,
                    FieldTag::EvidenceContent,
                ))
                .unwrap(),
                properties: serde_json::from_slice(&open(
                    &e.props_ct_b64,
                    e.id,
                    FieldTag::EvidenceProperties,
                ))
                .unwrap(),
            })
            .collect(),
    }
}

async fn post_unseal_commit(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
    body: routes::UnsealCommitRequest,
) -> Result<routes::CommitResponse, ApiError> {
    let state = fx::signing_state(pool).await;
    routes::unseal_commit(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::Json(body),
    )
    .await
    .map(|json| json.0)
}

/// An unseal-commit may only name claims its own plan froze.
///
/// The authority §6.6 grants is over the plan's TARGET GROUP, so the set of rows
/// a commit may mutate has to be the set that authority was granted over. The
/// seal direction has always checked it; this asserts the reverse direction does
/// too, because an unseal writes CALLER-SUPPLIED plaintext and then drops the
/// ciphertext — and the server holds no key with which to tell the supplied
/// plaintext from any other string.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_commit_is_scoped_to_its_own_plan(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;

    let mine = seed_subject(&pool, &world, "the claim this plan froze").await;
    let theirs = seed_subject(&pool, &world, "a claim another ceremony sealed").await;

    let my_plan = applied_seal_plan(&pool, &world, &[mine]).await;
    seal_through_routes(&pool, &world, my_plan, 1).await;
    let other_plan = applied_seal_plan(&pool, &world, &[theirs]).await;
    seal_through_routes(&pool, &world, other_plan, 1).await;

    let sentinel = format!("[sealed:x{}]", theirs.simple());
    let injected = routes::UnsealCommitRequest {
        reseal: false,
        items: vec![routes::UnsealCommitEntry {
            claim_id: theirs,
            epoch: 0,
            ciphertext_digest: "b3:".to_string(),
            content_hash_b64: b64(blake3::hash(b"substituted").as_bytes()),
            content: "substituted".to_string(),
            labels: Vec::new(),
            properties: serde_json::json!({}),
            versions: Vec::new(),
            evidence: Vec::new(),
        }],
    };
    let err = post_unseal_commit(&pool, &world, my_plan, injected)
        .await
        .expect_err("an unseal-commit naming a claim outside its plan must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("not items of plan")),
        "expected a refusal naming the plan, got {err:?}"
    );

    let (content, ciphertext_rows): (String, i64) = sqlx::query_as(
        "SELECT c.content, \
                (SELECT count(*) FROM claim_encryption ce WHERE ce.claim_id = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(theirs)
    .fetch_one(&pool)
    .await
    .expect("read the other plan's claim");
    assert_eq!(
        content, sentinel,
        "a refused unseal must leave the other plan's claim exactly as it was"
    );
    assert_eq!(
        ciphertext_rows, 1,
        "the ciphertext is the only remaining copy of that plaintext; a refused commit must not \
         delete it"
    );
}

/// An unseal-commit that omits a sealed row is refused, and the ciphertext lives.
///
/// The mirror of `a_commit_missing_a_tcb_member_is_refused_and_seals_nothing`,
/// and the stakes are higher in this direction: the seal already destroyed the
/// plaintext, so a version row whose ciphertext is dropped without its plaintext
/// being restored is unrecoverable by anyone, key-holder included.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_commit_that_omits_a_sealed_row_is_refused(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject whose version the unseal forgets").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;

    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(manifest.items.len(), 1);
    let mut entry = unseal_entry(&manifest.items[0]);
    assert_eq!(entry.versions.len(), 1);
    entry.versions.clear();

    let err = post_unseal_commit(
        &pool,
        &world,
        plan,
        routes::UnsealCommitRequest {
            reseal: false,
            items: vec![entry],
        },
    )
    .await
    .expect_err("an unseal-commit that leaves a ciphertext row uncovered must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message }
                 if message.contains("claim_version_encryption")),
        "expected a refusal naming the uncovered table, got {err:?}"
    );

    let (versions, heads): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM claim_version_encryption WHERE claim_id = $1), \
                (SELECT count(*) FROM claim_encryption WHERE claim_id = $1)",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("count ciphertext rows");
    assert_eq!(
        (versions, heads),
        (1, 1),
        "a refused unseal must leave every ciphertext row in place"
    );
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read the claim");
    assert_eq!(content, format!("[sealed:x{}]", claim.simple()));
}

/// An unseal-commit that names another group's evidence row on the claim is
/// refused, and that row is left as it was.
///
/// After ruling R-78 a sealed claim can carry a row the seal did not cover:
/// another group's, still in plaintext. The route's cover check refuses a
/// commit whose evidence set is not exactly the sealed set, so a commit that
/// adds that row (with a substitute body) never reaches the mutation; the
/// repository also skips a row with no ciphertext
/// (`seal_side_channels::an_unseal_leaves_evidence_another_group_holds_untouched`).
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_commit_naming_another_groups_evidence_is_refused(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a sealed subject with another group's row").await;
    let (_other, other_group) = viewer_fixture::seed_agent_with_group(&pool, "r78-unseal").await;
    let held_body = format!("another group's evidence, never sealed {}", Uuid::new_v4());
    let held = seed_held_body(&pool, claim, other_group, &held_body).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    let held_before = evidence_state(&pool, held).await;
    assert!(!held_before.4, "fixture: the held row was not sealed");

    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(manifest.items.len(), 1);
    let mut entry = unseal_entry(&manifest.items[0]);
    assert!(
        entry.evidence.iter().all(|e| e.id != held),
        "fixture: the unseal manifest does not serve the held row"
    );
    entry.evidence.push(routes::UnsealCommitEvidenceEntry {
        id: held,
        raw_content: Some("a substitute body".to_string()),
        properties: serde_json::json!({}),
    });

    let err = post_unseal_commit(
        &pool,
        &world,
        plan,
        routes::UnsealCommitRequest {
            reseal: false,
            items: vec![entry],
        },
    )
    .await
    .expect_err("an unseal-commit naming a row outside the sealed set must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("evidence_encryption")),
        "expected a refusal naming the evidence cover, got {err:?}"
    );
    assert_eq!(
        evidence_state(&pool, held).await,
        held_before,
        "a refused unseal must leave another group's evidence exactly as it was"
    );
    let heads: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count ciphertext rows");
    assert_eq!(heads, 1, "and the claim stays sealed");
}

/// Unseal a whole plan through the routes, and assert it restored everything.
async fn unseal_through_routes(pool: &PgPool, world: &fx::World, plan: Uuid, expect: usize) {
    let manifest = fetch_unseal_manifest(pool, world, plan).await;
    assert_eq!(manifest.items.len(), expect);
    let items = manifest.items.iter().map(unseal_entry).collect();
    let resp = post_unseal_commit(
        pool,
        world,
        plan,
        routes::UnsealCommitRequest {
            reseal: false,
            items,
        },
    )
    .await
    .expect("unseal commit");
    assert_eq!(resp.committed, expect);
}

/// The digest a dispatch route wants echoed back, as the route spells it.
async fn echoed_digest(pool: &PgPool, plan: Uuid) -> String {
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT plan_digest FROM privatization_plans WHERE id = $1")
            .bind(plan)
            .fetch_one(pool)
            .await
            .expect("read the plan's stored digest");
    format!("b3:{}", hex::encode(stored))
}

/// Ask the revert route to un-apply a plan.
async fn post_revert(
    pool: &PgPool,
    world: &fx::World,
    plan: Uuid,
) -> Result<axum::http::StatusCode, ApiError> {
    let state = fx::split_state(pool).await;
    let digest = echoed_digest(pool, plan).await;
    routes::revert_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
        axum::Json(routes::RevertRequest {
            plan_digest: digest,
        }),
    )
    .await
    .map(|(status, _)| status)
}

/// FINAL-PLAN acceptance clause 10, POSITIVE arm — a seal plan becomes
/// revertible once its items are unsealed, and the revert actually runs.
///
/// # Why it lives here and not in `privatization_revert.rs`
///
/// That file measures the refusal's CONDITION against a stub ciphertext, which
/// keeps its assertions independent of the key ceremony. Clause 10's positive
/// arm is the opposite requirement: it is only meaningful over ciphertext the
/// PRODUCT wrote and the product removed, because the thing it must prove is
/// that `seal-commit`'s row and `unseal-commit`'s deletion are the same row the
/// revert route counts. The drivers for both are in this file.
///
/// # Both arms, in one run, against one plan
///
/// The 409 is asserted first on the SAME plan that is then unsealed and
/// reverted. Two separate plans would leave open the possibility that the
/// refusal and the acceptance differ for some reason other than the seal — a
/// revert that always 409'd and a revert that always 202'd would each pass one
/// half of a two-plan version of this test.
///
/// # The effect, not the status
///
/// A `202` only says the dispatch was accepted. The revert handler is run and
/// the claim's tenancy is read afterwards, because clause 10 is a claim about
/// the corpus ending up back where it started, not about a status code.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_plan_becomes_revertible_once_its_items_are_unsealed(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let plaintext = "a result that is sealed, unsealed and then un-privatized";
    let claim = seed_subject(&pool, &world, plaintext).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    seal_through_routes(&pool, &world, plan, 1).await;

    // The negative arm, over ciphertext this ceremony actually wrote.
    let err = post_revert(&pool, &world, plan)
        .await
        .expect_err("a plan whose item is sealed must not be revertible");
    assert!(
        matches!(&err, ApiError::Conflict { reason } if reason.contains('1')),
        "expected a 409 carrying the still-sealed count, got {err:?}"
    );
    assert_eq!(
        fx::plan_state(&pool, plan).await,
        "applied",
        "a refused revert must not move the plan"
    );

    unseal_through_routes(&pool, &world, plan, 1).await;
    let sealed_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count ciphertext rows");
    assert_eq!(
        sealed_rows, 0,
        "CALIBRATION: the unseal must remove the row the 409 counts, or the acceptance below \
         measures nothing about the seal"
    );

    // The positive arm.
    let status = post_revert(&pool, &world, plan)
        .await
        .expect("a fully unsealed seal plan must be revertible");
    assert_eq!(status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(fx::plan_state(&pool, plan).await, "reverting");

    // And it completes: the claim goes back to the tenancy the apply moved it
    // out of, carrying the plaintext the unseal restored.
    let scoped = fx::scoped(&pool).await;
    // The correlation id the ROUTE minted, not one this test invents: §6.5.5's
    // sixth re-validation condition compares the job's correlation id against
    // the dispatch event, so a fabricated one would make the handler refuse.
    let correlation = sqlx::query_scalar::<_, String>(
        "SELECT correlation_id FROM security_events \
          WHERE event_type = $1 AND details->>'plan_id' = $2::text \
            AND correlation_id IS NOT NULL \
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(epigraph_jobs::privatization::DISPATCH_EVENT_TYPE)
    .bind(plan)
    .fetch_one(&pool)
    .await
    .expect("the revert dispatch wrote a correlated security event");
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &correlation),
        50,
    )
    .await
    .expect("run the revert");

    assert_eq!(
        fx::plan_state(&pool, plan).await,
        "reverted",
        "the revert handler must carry the plan to its terminal state"
    );
    let (visibility, content): (String, String) =
        sqlx::query_as("SELECT visibility, content FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the reverted claim");
    assert_eq!(
        (visibility.as_str(), content.as_str()),
        ("public", plaintext),
        "clause 10 asks for the corpus back where it started: public, with its plaintext"
    );
}

/// Migration 354 dropped the harvester tables, so a seal blanks no source text
/// any more: the seal preview carries neither the shared-fragment count
/// (`D-PR21-shared-fragment-count`, the `counts.shared_source_fragments`
/// field) nor the `side_effects.unrecoverable` sentence it qualified, and a
/// restrict preview carries neither as before. Read from the route's own
/// serialised response, the wire shape a client sees.
///
/// Fails before this change: the seal preview names `unrecoverable` and
/// serialises `shared_source_fragments` (and the route's count reads the
/// dropped provenance table).
#[sqlx::test(migrations = "../../migrations")]
async fn the_seal_preview_states_no_source_text_loss(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let subject = seed_subject(&pool, &world, "a claim this plan seals").await;
    let seal = serde_json::to_value(seal_preview(&pool, &world, &[subject]).await)
        .expect("serialise the seal preview");
    assert!(
        seal["side_effects"]["destroys_derived_rows"].is_array(),
        "CALIBRATION: this is a seal preview, which names what it destroys: {seal}"
    );
    assert!(
        seal["side_effects"].get("unrecoverable").is_none(),
        "{seal}"
    );
    assert!(
        seal["counts"].get("shared_source_fragments").is_none(),
        "{seal}"
    );
    let other = seed_subject(&pool, &world, "a claim this plan restricts").await;
    let restrict = serde_json::to_value(restrict_preview(&pool, &world, &[other]).await)
        .expect("serialise the restrict preview");
    assert!(
        restrict["side_effects"].get("unrecoverable").is_none()
            && restrict["counts"].get("shared_source_fragments").is_none(),
        "{restrict}"
    );
}

/// Create a plan through the ROUTE and return its preview, without applying it.
///
/// The preview is the consent surface, so the assertions above read it out of
/// the route's own response. A helper that re-issued the repository's
/// query would assert a copy of the statement against itself and would pass
/// even if nothing ever reached the operator.
async fn seal_preview(pool: &PgPool, world: &fx::World, seeds: &[Uuid]) -> routes::PlanPreview {
    let state = fx::split_state(pool).await;
    let (_status, preview) = routes::create_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::Json(routes::CreatePlanRequest {
            mode: Some("seal".to_string()),
            target_group_id: world.target_group,
            seeds: routes::PlanSeeds {
                ids: Some(routes::SeedIds {
                    claims: seeds.to_vec(),
                }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: None,
            pad_to: Some(i32::try_from(PAD_TO).unwrap()),
        }),
    )
    .await
    .expect("create a seal plan");
    preview.0
}

/// A `restrict` plan's preview, for the `None` arm.
async fn restrict_preview(pool: &PgPool, world: &fx::World, seeds: &[Uuid]) -> routes::PlanPreview {
    let state = fx::split_state(pool).await;
    let (_status, preview) = routes::create_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::Json(routes::CreatePlanRequest {
            mode: None,
            target_group_id: world.target_group,
            seeds: routes::PlanSeeds {
                ids: Some(routes::SeedIds {
                    claims: seeds.to_vec(),
                }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: None,
            pad_to: None,
        }),
    )
    .await
    .expect("create a restrict plan");
    preview.0
}

/// How many times a manifest read was audited for this plan.
async fn manifest_reads(pool: &PgPool, plan: Uuid, action: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM privatization_audit WHERE plan_id = $1 AND action = $2",
    )
    .bind(plan)
    .bind(action)
    .fetch_one(pool)
    .await
    .expect("count audited manifest reads")
}

/// `D-PR21-manifest-paging-untested` — both manifests page, and a short final
/// page ENDS the walk.
///
/// # What was untested
///
/// Every manifest call in this file passed `cursor: None, limit: None`, and
/// `manifest_limit` turns `None` into the 500 ceiling, so every test was a
/// single page. Neither route's `next_cursor` nor the CLI's loop over it had
/// ever been exercised.
///
/// # A measurement that corrects the recorded hazard
///
/// The obligation predicted "a cursor that failed to advance would loop
/// forever". It would not: both CLI loops break on an empty page. What the code
/// actually did was hand back a cursor after a page that did not fill the
/// limit, so every walk ended with one extra request. On this route that is not
/// merely wasteful — a manifest read is dual-logged as a plaintext disclosure,
/// so the trailing request wrote an audit pair for a read that served nothing.
/// The routes now end the walk on a short page, matching `list_plans`, and the
/// audit count below is what holds them to it.
///
/// # Why the pages are compared as a SET
///
/// The failure a paging test exists to catch is a cursor that advances wrongly
/// and skips a row — a claim the operator can then never finish sealing.
/// Asserting page lengths alone would pass over exactly that: two pages of two
/// and one are the right shape whether or not they are the right three claims.
#[sqlx::test(migrations = "../../migrations")]
async fn both_manifests_page_and_a_short_final_page_ends_the_walk(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let mut seeded = Vec::new();
    for n in 0..3 {
        seeded.push(seed_subject(&pool, &world, &format!("paged subject {n}")).await);
    }
    let plan = applied_seal_plan(&pool, &world, &seeded).await;
    let expected: std::collections::BTreeSet<Uuid> = seeded.iter().copied().collect();

    // --- seal direction ---
    let first = fetch_seal_manifest_page(&pool, &world, plan, None, Some(2))
        .await
        .expect("first seal page");
    assert_eq!(first.items.len(), 2, "limit=2 must bound the page");
    let cursor = first
        .next_cursor
        .expect("a full page must offer a cursor, or the walk cannot continue");

    let second = fetch_seal_manifest_page(&pool, &world, plan, Some(cursor), Some(2))
        .await
        .expect("second seal page");
    assert_eq!(second.items.len(), 1, "the tail page holds the remainder");
    assert_eq!(
        second.next_cursor, None,
        "a page short of the limit is the last page; offering a cursor here buys one more \
         request whose only answer is empty, and audits it as a plaintext read"
    );

    let walked: std::collections::BTreeSet<Uuid> = first
        .items
        .iter()
        .chain(second.items.iter())
        .map(|i| i.claim_id)
        .collect();
    assert_eq!(
        walked, expected,
        "the walk must visit every frozen claim exactly once; a cursor that advanced wrongly \
         would skip one and the operator could never finish sealing it"
    );
    assert_eq!(
        manifest_reads(&pool, plan, "plan.seal_manifest").await,
        2,
        "two pages, two audited reads — a third would be the trailing empty page"
    );

    // Each page is committable on its own, which is what the CLI's loop does.
    for page in [&first, &second] {
        let resp = post_seal_commit(&pool, &world, plan, seal_body(page).await)
            .await
            .expect("commit one page");
        assert_eq!(resp.committed, page.items.len());
    }

    // --- unseal direction ---
    let first = fetch_unseal_manifest_page(&pool, &world, plan, None, Some(2)).await;
    assert_eq!(first.items.len(), 2);
    let cursor = first.next_cursor.expect("a full page offers a cursor");
    let second = fetch_unseal_manifest_page(&pool, &world, plan, Some(cursor), Some(2)).await;
    assert_eq!(second.items.len(), 1);
    assert_eq!(
        second.next_cursor, None,
        "the unseal manifest must end its walk on a short page too — it is the direction that \
         hands back the ciphertext, so a spurious audited read matters more here, not less"
    );
    let walked: std::collections::BTreeSet<Uuid> = first
        .items
        .iter()
        .chain(second.items.iter())
        .map(|i| i.claim_id)
        .collect();
    assert_eq!(walked, expected);
    assert_eq!(
        manifest_reads(&pool, plan, "plan.unseal_manifest").await,
        2,
        "two pages, two audited reads"
    );
}

// ── ops F14: the runner half of the re-embedding the unseal asks for ──────

/// The `EmbeddingJobService` the runner installs, over a deterministic
/// provider.
///
/// The provider is a mock, and the boot-time rule is that a mock provider must
/// NOT be registered — those are not in tension. The rule is about which
/// PROVIDER may write the live ANN column and is asserted by
/// `embedding_restore::tests::only_openai_may_write_the_claim_embedding_column`.
/// What this file measures is the service's own behaviour — which row it reads,
/// which row it writes, and which row it refuses — and that is a property of
/// the statements it issues, not of the vectors' contents.
fn restore_service(
    scoped: &std::sync::Arc<epigraph_db::ScopedPool>,
) -> epigraph_api::embedding_restore::ClaimEmbeddingJobService {
    let embedder = std::sync::Arc::new(epigraph_embeddings::MockProvider::new(
        epigraph_embeddings::EmbeddingConfig::openai(1536),
    ));
    epigraph_api::embedding_restore::ClaimEmbeddingJobService::new(
        std::sync::Arc::clone(scoped),
        embedder,
    )
}

/// The one pending `embedding_generation` job naming `claim`, as the runner
/// would see it.
///
/// Read through `PostgresJobQueue::get` rather than reconstructed from the row,
/// so the `Job` the handler is given is the one the queue actually yields.
async fn pending_embedding_job(pool: &PgPool, claim: Uuid) -> epigraph_jobs::Job {
    let id: Uuid = sqlx::query_scalar(
        "SELECT id FROM jobs \
          WHERE job_type = 'embedding_generation' AND state = 'pending' \
            AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the unseal enqueued exactly one pending embedding job for this claim");
    epigraph_jobs::JobQueue::get(
        &epigraph_jobs::PostgresJobQueue::new(pool.clone()),
        epigraph_jobs::JobId::from_uuid(id),
    )
    .await
    .expect("the queue yields the enqueued job")
}

/// `(embedding, embedding_3072)` as text, so a NULL is distinguishable.
async fn vectors(pool: &PgPool, claim: Uuid) -> (Option<String>, Option<String>) {
    sqlx::query_as("SELECT embedding::text, embedding_3072::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the claim's vector columns")
}

/// `D-PR21-embedding-handler-unregistered` — the enqueued job now RESTORES a
/// vector instead of marking that one is wanted.
///
/// # What the defect was, precisely
///
/// `ConfigurableEmbeddingHandler` and its `EmbeddingJobService` trait have both
/// existed for a long time. Nothing implemented the trait, so the handler could
/// not be constructed, so the runner registered nothing for the job type
/// `unseal-commit` enqueues. The row went in and nothing ever took it out.
///
/// # Why this asserts the column and not the status code
///
/// A `202` from `unseal-commit` and a `pending` row in `jobs` are exactly what
/// the tree had before this change, and are exactly the defect. The only
/// assertion that can tell the fix from the defect is `claims.embedding` moving
/// from NULL to non-NULL — so that transition is measured at three points, with
/// the job's departure from the queue measured beside it.
///
/// # `embedding_3072` is deliberately still NULL at the end
///
/// The seal nulls both vector columns; this job restores the 1536-dimension one
/// that `claims.embedding` holds and that the audit's gap clause reads. The
/// 3072-dimension column is written by `epigraph-cli reembed` and is not part
/// of this path. The assertion is here so that the half this closes and the
/// half it does not are both on the record.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unsealed_claim_regains_its_embedding_when_the_job_is_drained(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let plaintext = "a catalyst result whose vector must come back";
    let claim = seed_subject(&pool, &world, plaintext).await;
    fx::give_embedding(&pool, claim).await;
    assert!(
        vectors(&pool, claim).await.0.is_some(),
        "CALIBRATION: the claim must start WITH a vector, or 'the seal removed it' is unmeasured"
    );

    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    assert_eq!(
        vectors(&pool, claim).await,
        (None, None),
        "the seal must null BOTH vector columns; a plaintext-derived vector surviving a seal is \
         a confidentiality failure, not an embedding gap"
    );

    unseal_through_routes(&pool, &world, plan, 1).await;
    assert_eq!(
        vectors(&pool, claim).await.0,
        None,
        "CALIBRATION: unseal restores plaintext, not vectors — if the column were already \
         non-NULL here the handler below would be proving nothing"
    );

    // Drain, exactly as the runner's loop does: take the job the queue yields,
    // hand it to the registered handler, and record the outcome.
    let scoped = fx::scoped(&pool).await;
    let handler = epigraph_jobs::ConfigurableEmbeddingHandler::new(std::sync::Arc::new(
        restore_service(&scoped),
    ));
    assert_eq!(
        epigraph_jobs::JobHandler::job_type(&handler),
        "embedding_generation",
        "CALIBRATION: the handler must claim the job type unseal-commit enqueues, or the runner \
         would never route this job to it"
    );
    let mut job = pending_embedding_job(&pool, claim).await;
    // The unseal's re-embedding job has a RETRY budget (backlog 1320b4e3). With
    // the one attempt every privatization job carries, a single transient
    // provider error (a 429, a 503, a timeout) failed it for good and left the
    // restored claim with no vector; the drain's retry ladder never applied.
    assert!(
        job.retry_count == 0 && job.max_retries > 1,
        "the unseal enqueued its embedding_generation job with retry_count={} and \
         max_retries={}: one transient provider error would fail it permanently",
        job.retry_count,
        job.max_retries
    );
    assert_eq!(
        i64::from(job.max_retries),
        i64::from(epigraph_db::repos::privatization::EMBEDDING_RESTORE_JOB_ATTEMPTS)
    );
    epigraph_jobs::JobHandler::handle(&handler, &job)
        .await
        .expect("the embedding job must succeed for an unsealed claim");
    job.transition_to(epigraph_jobs::JobState::Running)
        .expect("pending -> running");
    job.transition_to(epigraph_jobs::JobState::Completed)
        .expect("running -> completed");
    epigraph_jobs::JobQueue::update(&epigraph_jobs::PostgresJobQueue::new(pool.clone()), &job)
        .await
        .expect("record the terminal state");

    let (embedding, embedding_3072) = vectors(&pool, claim).await;
    assert!(
        embedding.is_some(),
        "THE FIX: a drained embedding_generation job must leave the claim with a vector; it is \
         still NULL, so the job is still a marker"
    );
    assert_eq!(
        embedding_3072, None,
        "the 3072-dimension column is NOT restored by this path; `epigraph-cli reembed` writes \
         it, and recording that here keeps the closed half from reading as the whole"
    );

    let still_pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs \
          WHERE job_type = 'embedding_generation' AND state = 'pending' \
            AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("count pending embedding jobs");
    assert_eq!(
        still_pending, 0,
        "the job must LEAVE the queue; a handler that ran but left the row pending would be \
         re-run forever"
    );
}

/// A claim that is SEALED gets no vector, and the refusal is in the statement.
///
/// # Why this is the more important of the two directions
///
/// The failure this guards is not "the restoration did not happen". It is a
/// plaintext-derived vector written onto a row whose content is ciphertext the
/// server cannot read — which the operational audit treats as a confidentiality
/// violation rather than an embedding gap, and which no amount of later
/// backfill undoes.
///
/// The window is real: the job is enqueued by one ceremony and drained later,
/// and a second plan can seal the same claim in between. So the check cannot
/// live in the handler's control flow, and both halves are asserted here — the
/// read refuses to hand over text, and the write refuses the row even when text
/// is supplied directly.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_is_refused_a_vector_by_both_halves_of_the_restore(pool: PgPool) {
    use epigraph_jobs::EmbeddingJobService as _;

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject that stays sealed").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;

    let scoped = fx::scoped(&pool).await;
    let service = restore_service(&scoped);

    // Half one: no text is handed out, so the provider is never called on a
    // sealed row and the handler completes the job as a skip.
    assert_eq!(
        service
            .get_claim_text(claim)
            .await
            .expect("the read itself must succeed"),
        None,
        "a sealed claim must yield no text to embed"
    );

    // Half two: even given text, the write refuses the row. This is the half
    // that closes the window between the two, and it is the half a reviewer
    // cannot see by reading the handler.
    let stored = service
        .generate_and_store(claim, "plaintext that must not become a vector")
        .await;
    assert!(
        stored.is_err(),
        "storing a vector on a sealed claim must fail, got {stored:?}"
    );

    let (embedding, embedding_3072) = vectors(&pool, claim).await;
    assert_eq!(
        (embedding, embedding_3072),
        (None, None),
        "THE INVARIANT: a sealed claim carries no vector on either column"
    );
    let ciphertext: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count ciphertext rows");
    assert_eq!(
        ciphertext, 1,
        "CALIBRATION: the claim must still be sealed, or the refusals above are about an \
         ordinary claim"
    );
}

/// `wait`, for at most a minute: a step that never comes fails the test, and says
/// which it was, instead of hanging it.
async fn in_time<F: std::future::Future>(what: &str, wait: F) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(60), wait)
        .await
        .unwrap_or_else(|_| panic!("waited a minute for {what}, which never came"))
}

/// An embedder that records what it is sent and, when it has no permit, waits
/// inside the call so a test can change the row meanwhile.
struct WatchedEmbedder {
    inner: epigraph_embeddings::MockProvider,
    seen: std::sync::Mutex<Vec<String>>,
    called: tokio::sync::Notify,
    permits: tokio::sync::Semaphore,
}

impl WatchedEmbedder {
    fn new(permits: usize) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            inner: epigraph_embeddings::MockProvider::new(
                epigraph_embeddings::EmbeddingConfig::openai(1536),
            ),
            seen: std::sync::Mutex::default(),
            called: tokio::sync::Notify::new(),
            permits: tokio::sync::Semaphore::new(permits),
        })
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }
}

#[async_trait::async_trait]
impl epigraph_embeddings::EmbeddingService for WatchedEmbedder {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, epigraph_embeddings::EmbeddingError> {
        self.seen.lock().expect("lock").push(text.to_string());
        self.called.notify_one();
        in_time("the test's permit to answer", self.permits.acquire())
            .await
            .expect("open")
            .forget();
        self.inner.generate(text).await
    }

    async fn batch_generate(
        &self,
        texts: &[&str],
    ) -> Result<Vec<Vec<f32>>, epigraph_embeddings::EmbeddingError> {
        self.inner.batch_generate(texts).await
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn token_usage(&self) -> epigraph_embeddings::TokenUsage {
        self.inner.token_usage()
    }

    fn reset_token_usage(&self) {
        self.inner.reset_token_usage();
    }

    async fn health_check(&self) -> Result<(), epigraph_embeddings::EmbeddingError> {
        self.inner.health_check().await
    }
}

/// The evidence rows of `claim`, in id order, with whether each has a vector.
async fn evidence_vectors(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, bool)> {
    sqlx::query_as("SELECT id, embedding IS NOT NULL FROM evidence WHERE claim_id = $1 ORDER BY id")
        .bind(claim)
        .fetch_all(pool)
        .await
        .expect("read the evidence vectors")
}

/// Run the restore of one evidence row's vector, its error as text.
async fn restore_evidence(
    service: &epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService,
    evidence: Uuid,
) -> Result<epigraph_jobs::EvidenceEmbeddingOutcome, String> {
    epigraph_jobs::EvidenceEmbeddingJobService::restore_evidence_embedding(service, evidence)
        .await
        .map_err(|e| e.to_string())
}

/// Give every evidence row of `claim` a vector.
async fn give_evidence_vectors(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "UPDATE evidence SET embedding = array_fill(0.5::real, ARRAY[1536])::vector \
          WHERE claim_id = $1",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("give the evidence vectors");
}

/// Give `claim` a figure whose paper lets it be kept.
async fn seed_figure(pool: &PgPool, claim: Uuid, caption: Option<&str>) -> Uuid {
    sqlx::query(
        "INSERT INTO papers (doi, title, licence, visibility, owner_group_id) \
         SELECT '10.0000/open', 'Open', 'CC-BY-4.0', 'public', \
                '00000000-0000-0000-0000-000000000000' \
          WHERE NOT EXISTS (SELECT 1 FROM papers WHERE doi = '10.0000/open')",
    )
    .execute(pool)
    .await
    .expect("seed a paper whose figures may be kept");
    sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id, properties) \
         VALUES ($1, 'figure', 'aW1hZ2UgYnl0ZXM=', $2, $3) RETURNING id",
    )
    .bind(
        blake3::hash(format!("{claim}:{caption:?}").as_bytes())
            .as_bytes()
            .as_slice(),
    )
    .bind(claim)
    .bind(serde_json::json!({
        "type": "figure", "doi": "10.0000/open", "mime_type": "image/png", "caption": caption
    }))
    .fetch_one(pool)
    .await
    .expect("seed a figure")
}

/// The kinds of evidence a submission does not embed: `(name, evidence_type,
/// mime type)`. A document that holds an image is one of them.
const NOT_EMBEDDED: [(&str, &str, Option<&str>); 6] = [
    ("a testimony", "testimony", None),
    ("an observation", "observation", None),
    ("a literature reference", "reference", None),
    ("a PDF document", "document", Some("application/pdf")),
    ("an image document", "document", Some("image/png")),
    (
        "an upper-case image document",
        "document",
        Some("IMAGE/PNG"),
    ),
];

/// Give `claim` an evidence row of a kind in [`NOT_EMBEDDED`], with its name as
/// its text and a caption beside it.
async fn seed_not_embedded(
    pool: &PgPool,
    claim: Uuid,
    (name, evidence_type, mime_type): (&str, &str, Option<&str>),
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id, properties) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(
        blake3::hash(format!("{claim}:{name}").as_bytes())
            .as_bytes()
            .as_slice(),
    )
    .bind(evidence_type)
    .bind(name)
    .bind(claim)
    .bind(serde_json::json!({ "mime_type": mime_type, "caption": "not a figure's" }))
    .fetch_one(pool)
    .await
    .expect("seed evidence")
}

/// The evidence rows a vector is queued for, in id order.
async fn queued_evidence(pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT (payload #>> '{EvidenceEmbeddingGeneration,evidence_id}')::uuid AS id \
           FROM jobs WHERE job_type = 'evidence_embedding_generation' AND state = 'pending' \
          ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("read the queued evidence jobs")
}

/// Drain the queue through the drain's own runner, with `embedder` as the owning
/// provider.
async fn drain_with(pool: &PgPool, embedder: &std::sync::Arc<WatchedEmbedder>) {
    let queue = epigraph_jobs::PostgresJobQueue::new(pool.clone());
    let runner = epigraph_api::jobs_drain::build_job_runner(
        fx::scoped(pool).await,
        std::sync::Arc::new(queue.clone()),
        embedder.clone(),
        epigraph_api::embedding_restore::EmbeddingProviderKind::OpenAi,
    );
    let report =
        epigraph_api::jobs_drain::drain(&runner, &queue, std::time::Duration::from_secs(600))
            .await
            .expect("drain");
    assert_eq!(report.exit_code(), 0, "{report:?}");
}

/// A claim sealed and unsealed for good gets a vector back on itself and on its
/// figures once the queue is drained: what a submission embeds, from the same
/// text, a caption or the constant for a figure that has none. No other kind of
/// evidence is queued, sent or given a vector.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unsealed_claims_evidence_regains_its_vectors_when_the_queue_is_drained(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "the measured text").await;
    let mut figures = vec![
        seed_figure(&pool, claim, Some("the caption of the figure")).await,
        seed_figure(&pool, claim, None).await,
    ];
    figures.sort_unstable();
    for kind in NOT_EMBEDDED {
        seed_not_embedded(&pool, claim, kind).await;
    }
    fx::give_embedding(&pool, claim).await;
    give_evidence_vectors(&pool, claim).await;

    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    unseal_through_routes(&pool, &world, plan, 1).await;
    let bare = evidence_vectors(&pool, claim).await;
    assert_eq!(bare.len(), 3 + NOT_EMBEDDED.len(), "PREMISE");
    assert!(bare.iter().all(|(_, has)| !has), "CALIBRATION: {bare:?}");
    assert_eq!(vectors(&pool, claim).await.0, None, "CALIBRATION");
    assert_eq!(queued_evidence(&pool).await, figures);

    let embedder = WatchedEmbedder::new(100);
    drain_with(&pool, &embedder).await;

    assert!(vectors(&pool, claim).await.0.is_some(), "the claim");
    let mut restored = evidence_vectors(&pool, claim).await;
    restored.retain(|(_, has)| *has);
    let restored: Vec<Uuid> = restored.into_iter().map(|(id, _)| id).collect();
    assert_eq!(restored, figures);
    let mut seen = embedder.seen();
    seen.sort();
    assert_eq!(
        seen,
        [
            "scientific figure",
            "the caption of the figure",
            "the measured text"
        ]
    );
}

/// A claim with a figure and both services over one watched embedder.
struct HeldRig {
    claim: Uuid,
    figure: Uuid,
    embedder: std::sync::Arc<WatchedEmbedder>,
    claims: epigraph_api::embedding_restore::ClaimEmbeddingJobService,
    evidence: epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService,
}

impl HeldRig {
    async fn new(pool: &PgPool, world: &fx::World, text: &str) -> Self {
        let claim = seed_subject(pool, world, text).await;
        let scoped = fx::scoped(pool).await;
        let embedder = WatchedEmbedder::new(100);
        Self {
            claim,
            figure: seed_figure(pool, claim, Some("its caption")).await,
            claims: epigraph_api::embedding_restore::ClaimEmbeddingJobService::new(
                scoped.clone(),
                embedder.clone(),
            ),
            evidence: epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService::new(
                scoped,
                embedder.clone(),
            ),
            embedder,
        }
    }

    /// Whether the claim job is handed the claim's text.
    async fn claim_is_readable(&self) -> bool {
        epigraph_jobs::EmbeddingJobService::get_claim_text(&self.claims, self.claim)
            .await
            .expect("the read")
            .is_some()
    }

    /// Neither job gets a text or sends one, also when the claim job already has
    /// the text in hand.
    async fn assert_held(&self, when: &str) {
        let sent = self.embedder.seen();
        assert!(!self.claim_is_readable().await, "{when}: the claim");
        assert_eq!(
            restore_evidence(&self.evidence, self.figure).await,
            Ok(epigraph_jobs::EvidenceEmbeddingOutcome::Skipped(
                "held_for_sealing"
            )),
            "{when}"
        );
        let late = epigraph_jobs::EmbeddingJobService::generate_and_store(
            &self.claims,
            self.claim,
            "read before",
        )
        .await;
        assert!(
            matches!(late, Err(epigraph_jobs::EmbeddingJobError::NotFound { .. })),
            "{when}: {late:?}"
        );
        assert_eq!(self.embedder.seen(), sent, "{when}: something was sent");
    }
}

/// Jobs an earlier unseal queued send nothing while a re-seal has the claim open;
/// once the claim is unsealed for good, the jobs of that unseal restore both
/// vectors.
#[sqlx::test(migrations = "../../migrations")]
async fn a_job_left_from_an_earlier_unseal_waits_out_a_reseal(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let rig = HeldRig::new(&pool, &world, "open for a page").await;
    let plan = applied_seal_plan(&pool, &world, &[rig.claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    unseal_through_routes(&pool, &world, plan, 1).await;
    assert!(rig.claim_is_readable().await, "unsealed for good");
    assert_eq!(queued_evidence(&pool).await, [rig.figure], "PREMISE");

    seal_through_routes(&pool, &world, plan, 1).await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true))
        .await
        .expect("open for a re-seal");
    rig.assert_held("open for a re-seal").await;
    drain_with(&pool, &rig.embedder).await;
    assert_eq!(rig.embedder.seen(), Vec::<String>::new());
    assert_eq!(queued_evidence(&pool).await, Vec::<Uuid>::new());
    assert_eq!(vectors(&pool, rig.claim).await.0, None);

    // Sealed again: a text read before that is not sent either.
    seal_through_routes(&pool, &world, plan, 1).await;
    let late = epigraph_jobs::EmbeddingJobService::generate_and_store(
        &rig.claims,
        rig.claim,
        "read before",
    )
    .await;
    assert!(late.is_err(), "{late:?}");
    assert_eq!(rig.embedder.seen(), Vec::<String>::new());

    unseal_through_routes(&pool, &world, plan, 1).await;
    drain_with(&pool, &rig.embedder).await;
    assert!(vectors(&pool, rig.claim).await.0.is_some());
    let mut seen = rig.embedder.seen();
    seen.sort();
    assert_eq!(seen, ["its caption", "open for a page"]);
}

/// Reverting the plan gives up a re-seal that was left half done, and the claim's
/// text is no longer held.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_of_a_reverted_plan_is_not_held_for_sealing(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let rig = HeldRig::new(&pool, &world, "never sealed again").await;
    // Owned by the target group before the plan, so still after the revert.
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(rig.claim)
        .bind(world.target_group)
        .execute(&pool)
        .await
        .expect("the group's own public claim");
    let plan = applied_seal_plan(&pool, &world, &[rig.claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true))
        .await
        .expect("open for a re-seal");
    rig.assert_held("open for a re-seal").await;

    // Only the owning group's re-seal counts: to another it is an ordinary claim.
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "new-owner").await;
    let mut conn = pool.acquire().await.expect("acquire");
    re_own(&mut conn, &[rig.claim], other_group).await;
    assert!(rig.claim_is_readable().await, "another group's claim");
    re_own(&mut conn, &[rig.claim], world.target_group).await;
    drop(conn);
    rig.assert_held("back with the plan's group").await;

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    let job = fx::revert_job(plan, world.actor, &correlation);
    fx::run_revert(&fx::scoped(&pool).await, &job, 50)
        .await
        .expect("revert");
    assert_eq!(fx::plan_state(&pool, plan).await, "reverted", "PREMISE");
    assert_eq!(
        fx::tenancy(&pool, rig.claim).await,
        ("public".to_string(), world.target_group),
        "PREMISE"
    );
    assert!(rig.claim_is_readable().await, "public again");
}

/// A claim an applied seal plan may still seal is held from the first moment. It
/// is not held once the plan has expired, once the group has unsealed it for good
/// since, or for a plan of a group that does not own it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_due_its_first_seal_is_not_sent_to_the_provider(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let rig = HeldRig::new(&pool, &world, "about to be sealed").await;
    assert!(rig.claim_is_readable().await, "CALIBRATION: no plan yet");
    let (restrict, _) = fx::create_plan(&pool, &world, &[rig.claim]).await;
    fx::run_plan(
        &pool,
        &world,
        &fx::scoped(&pool).await,
        restrict,
        "applying",
    )
    .await;
    assert_eq!(fx::plan_state(&pool, restrict).await, "applied", "PREMISE");
    assert!(
        rig.claim_is_readable().await,
        "a restrict plan seals nothing"
    );

    let first = applied_seal_plan(&pool, &world, &[rig.claim]).await;
    rig.assert_held("applied, not sealed").await;

    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "holder").await;
    let mut conn = pool.acquire().await.expect("acquire");
    re_own(&mut conn, &[rig.claim], other_group).await;
    assert!(rig.claim_is_readable().await, "another group's claim");
    re_own(&mut conn, &[rig.claim], world.target_group).await;
    rig.assert_held("back with the plan's group").await;

    let age = |plan: Uuid| {
        sqlx::query(
            "UPDATE privatization_plans SET created_at = created_at - interval '5 hours' \
              WHERE id = $1",
        )
        .bind(plan)
        .execute(&pool)
    };
    age(first).await.expect("age the plan");
    assert!(
        rig.claim_is_readable().await,
        "expired: it can seal nothing"
    );

    // Of two plans over the claim, the one used speaks for both.
    let second = applied_seal_plan(&pool, &world, &[rig.claim]).await;
    let third = applied_seal_plan(&pool, &world, &[rig.claim]).await;
    seal_through_routes(&pool, &world, third, 1).await;
    unseal_through_routes(&pool, &world, third, 1).await;
    assert!(rig.claim_is_readable().await, "unsealed for good: {second}");
    // A plan made after that is a new decision to seal it.
    applied_seal_plan(&pool, &world, &[rig.claim]).await;
    rig.assert_held("a later plan").await;
}

/// A seal plan whose apply found drift may still seal its claims, so it holds them
/// as an `applied` one does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_plan_applied_with_drift_holds_its_claims_text(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let rig = HeldRig::new(&pool, &world, "restated meanwhile").await;
    let (plan, _) = fx::create_plan_with_mode(&pool, &world, &[rig.claim], "seal").await;
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    let child = viewer_fixture::seed_public_claim(&pool, world.actor, "a restatement").await;
    fx::derived_from(&pool, child, rig.claim).await;
    fx::run_apply(
        &fx::scoped(&pool).await,
        &fx::apply_job(plan, world.actor, &correlation),
        50,
    )
    .await
    .expect("apply");
    assert_eq!(
        fx::plan_state(&pool, plan).await,
        "applied_with_drift",
        "PREMISE"
    );
    rig.assert_held("applied with drift").await;

    seal_through_routes(&pool, &world, plan, 1).await;
    unseal_through_routes(&pool, &world, plan, 1).await;
    assert!(rig.claim_is_readable().await, "unsealed for good");
}

/// The query `docs/tenancy.md` gives for the figures to queue again.
async fn figures_to_queue_again(pool: &PgPool) -> Vec<Uuid> {
    let docs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/tenancy.md"),
    )
    .expect("docs/tenancy.md is readable");
    let (_, after) = docs
        .split_once("- **No backfill fills `evidence.embedding`.**")
        .expect("the entry");
    let (_, after) = after.split_once("```sql\n").expect("its query");
    let (query, _) = after.split_once("```").expect("the query's end");
    sqlx::query_scalar(query)
        .fetch_all(pool)
        .await
        .expect("run the documented query")
}

/// The documented query lists the figures a new job would give a vector, and no
/// other: the job itself, run on every figure afterwards, agrees on each.
#[sqlx::test(migrations = "../../migrations")]
async fn the_documented_query_lists_the_figures_to_queue_again(pool: PgPool) {
    use epigraph_jobs::EvidenceEmbeddingOutcome as Outcome;

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let embedder = WatchedEmbedder::new(100);
    let run = |sql: &'static str, id: Uuid| {
        let pool = pool.clone();
        async move {
            let done = sqlx::query(sql).bind(id).execute(&pool).await.expect(sql);
            assert_eq!(done.rows_affected(), 1, "PREMISE: {sql}");
        }
    };
    const END: &str = "UPDATE jobs SET state = 'failed' \
          WHERE payload #>> '{EvidenceEmbeddingGeneration,evidence_id}' = $1::text";

    const AGE: &str = "UPDATE privatization_plans \
            SET created_at = created_at - interval '5 hours' WHERE id = $1";

    // Two jobs the drain ends as `completed`: one stores a vector, one skips its
    // figure because a new seal plan holds the claim.
    let mut figures = Vec::new();
    let mut claims = Vec::new();
    for case in ["embedded", "skipped"] {
        let claim = seed_subject(&pool, &world, case).await;
        figures.push(seed_figure(&pool, claim, Some(case)).await);
        claims.push(claim);
    }
    let [embedded, skipped] = figures[..] else {
        unreachable!()
    };
    let used = applied_seal_plan(&pool, &world, &claims).await;
    seal_through_routes(&pool, &world, used, 2).await;
    unseal_through_routes(&pool, &world, used, 2).await;
    let unused = applied_seal_plan(&pool, &world, &claims[1..]).await;
    drain_with(&pool, &embedder).await;
    let ended: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT e.id, j.state::text, e.embedding IS NOT NULL FROM jobs j \
           JOIN evidence e ON e.id::text = \
                j.payload #>> '{EvidenceEmbeddingGeneration,evidence_id}'",
    )
    .fetch_all(&pool)
    .await
    .expect("read the ended jobs");
    assert_eq!(ended.len(), 2, "PREMISE: {ended:?}");
    for (figure, has_vector) in [(embedded, true), (skipped, false)] {
        assert!(
            ended.contains(&(figure, "completed".to_string(), has_vector)),
            "PREMISE: {ended:?}"
        );
    }
    assert_eq!(
        figures_to_queue_again(&pool).await,
        Vec::<Uuid>::new(),
        "the plan may still seal the skipped one"
    );
    run(AGE, unused).await;
    assert_eq!(figures_to_queue_again(&pool).await, [skipped]);

    // Jobs that gave up, each on a figure whose state decides.
    let mut cases = vec![("embedded", embedded, false), ("skipped", skipped, true)];
    for (case, listed) in [
        ("failed", true),
        ("failed, no caption", true),
        ("blank caption", false),
        ("another kind", false),
        ("retired", false),
        ("telemetry label", false),
        ("telemetry event", false),
        ("opted out", false),
        ("sealed", false),
        ("open for a re-seal", false),
        ("due its first seal", false),
        ("reverted plan", true),
    ] {
        let claim = seed_subject(&pool, &world, case).await;
        let caption = match case {
            "failed, no caption" => None,
            "blank caption" => Some("  "),
            _ => Some(case),
        };
        let figure = seed_figure(&pool, claim, caption).await;
        if case == "reverted plan" {
            run(
                "UPDATE claims SET owner_group_id = \
                        (SELECT target_group_id FROM privatization_plans LIMIT 1) WHERE id = $1",
                claim,
            )
            .await;
        }
        let plan = applied_seal_plan(&pool, &world, &[claim]).await;
        seal_through_routes(&pool, &world, plan, 1).await;
        unseal_through_routes(&pool, &world, plan, 1).await;
        run(END, figure).await;
        match case {
            "another kind" => {
                run(
                    "UPDATE evidence SET evidence_type = 'testimony' WHERE id = $1",
                    figure,
                )
                .await;
            }
            "retired" => run("UPDATE claims SET is_current = false WHERE id = $1", claim).await,
            "telemetry label" => {
                run(
                    "UPDATE claims SET labels = '{telemetry}' WHERE id = $1",
                    claim,
                )
                .await;
            }
            "telemetry event" => {
                run(
                    "UPDATE claims SET properties = '{\"event\":\"x\"}' WHERE id = $1",
                    claim,
                )
                .await;
            }
            "opted out" => opt_out_of_embedding(&pool, claim).await,
            "sealed" => seal_through_routes(&pool, &world, plan, 1).await,
            "open for a re-seal" | "reverted plan" => {
                seal_through_routes(&pool, &world, plan, 1).await;
                let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
                post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true))
                    .await
                    .expect("open for a re-seal");
                if case == "reverted plan" {
                    let scoped = fx::scoped(&pool).await;
                    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
                    assert_eq!(fx::plan_state(&pool, plan).await, "reverted", "PREMISE");
                }
            }
            "due its first seal" => {
                applied_seal_plan(&pool, &world, &[claim]).await;
            }
            _ => {}
        }
        cases.push((case, figure, listed));
    }
    // Two whose claims were never sealed: a plan that expired unused, and a job that
    // waits beside one that gave up.
    let claim = seed_subject(&pool, &world, "expired plan").await;
    let expired = seed_figure(&pool, claim, Some("expired plan")).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    run(AGE, plan).await;
    cases.push(("expired plan", expired, true));
    let queued = seed_subject(&pool, &world, "queued already").await;
    let queued = seed_figure(&pool, queued, Some("queued already")).await;
    for (figure, state) in [(expired, "failed"), (queued, "failed"), (queued, "pending")] {
        sqlx::query(
            "INSERT INTO jobs (id, job_type, payload, state) \
             VALUES (gen_random_uuid(), 'evidence_embedding_generation', \
                     jsonb_build_object('EvidenceEmbeddingGeneration', \
                                        jsonb_build_object('evidence_id', $1::text)), $2)",
        )
        .bind(figure)
        .bind(state)
        .execute(&pool)
        .await
        .expect("a job of the figure");
    }

    let listed = figures_to_queue_again(&pool).await;
    assert!(!listed.contains(&queued), "queued already");
    for (case, figure, want) in &cases {
        assert_eq!(listed.contains(figure), *want, "{case}");
    }
    assert_eq!(
        listed.len(),
        cases.iter().filter(|c| c.2).count(),
        "nothing else"
    );

    let service = epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService::new(
        fx::scoped(&pool).await,
        embedder.clone(),
    );
    for (case, figure, want) in cases {
        let outcome = restore_evidence(&service, figure).await;
        let stored = matches!(outcome, Ok(Outcome::Stored { .. }));
        assert_eq!(stored, want, "{case}: {outcome:?}");
    }
}

/// What changes while the provider is answering decides whether the vector is
/// stored: it is computed from what the row was, so it is written only while the
/// row still is that. A row owed no vector any more ends the job; one that
/// changed is tried again, from its new state.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_vector_is_stored_only_on_the_row_it_was_computed_from(pool: PgPool) {
    use epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService;
    use epigraph_jobs::EvidenceEmbeddingOutcome as Outcome;

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let (_, narrower) = viewer_fixture::seed_agent_with_group(&pool, "narrower").await;
    let scoped = fx::scoped(&pool).await;

    for (change, ends) in [
        ("nothing", None),
        ("sealed again", Some("not_in_embedded_population")),
        ("claim retired", Some("not_in_embedded_population")),
        ("claim opted out", Some("not_in_embedded_population")),
        ("another kind", Some("not_in_embedded_population")),
        ("vector landed", Some("already_embedded")),
        ("narrowed", None),
        ("edited", None),
    ] {
        let claim = seed_subject(&pool, &world, &format!("text before: {change}")).await;
        let caption = format!("caption before: {change}");
        let evidence = seed_figure(&pool, claim, Some(&caption)).await;
        let plan = applied_seal_plan(&pool, &world, &[claim]).await;
        seal_through_routes(&pool, &world, plan, 1).await;
        unseal_through_routes(&pool, &world, plan, 1).await;

        let embedder = WatchedEmbedder::new(0);
        let service =
            EvidenceEmbeddingRestoreService::new(std::sync::Arc::clone(&scoped), embedder.clone());
        let run = restore_evidence(&service, evidence);
        let meanwhile = async {
            in_time("the provider call", embedder.called.notified()).await;
            match change {
                "sealed again" => seal_through_routes(&pool, &world, plan, 1).await,
                "claim retired" => {
                    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
                        .bind(claim)
                        .execute(&pool)
                        .await
                        .expect("retire");
                }
                "claim opted out" => opt_out_of_embedding(&pool, claim).await,
                "another kind" => {
                    sqlx::query("UPDATE evidence SET evidence_type = 'testimony' WHERE id = $1")
                        .bind(evidence)
                        .execute(&pool)
                        .await
                        .expect("change the kind");
                }
                "vector landed" => give_evidence_vectors(&pool, claim).await,
                "narrowed" => {
                    re_own(
                        &mut pool.acquire().await.expect("acquire"),
                        &[claim],
                        narrower,
                    )
                    .await;
                }
                "edited" => {
                    sqlx::query(
                        "UPDATE evidence SET properties = \
                             jsonb_set(properties, '{caption}', '\"caption after\"') \
                          WHERE id = $1",
                    )
                    .bind(evidence)
                    .execute(&pool)
                    .await
                    .expect("edit");
                }
                _ => {}
            }
            embedder.permits.add_permits(1);
        };
        let (outcome, ()) = tokio::join!(run, meanwhile);
        let stored: Option<String> =
            sqlx::query_scalar("SELECT embedding::text FROM evidence WHERE id = $1")
                .bind(evidence)
                .fetch_one(&pool)
                .await
                .expect("read the vector");

        if change == "nothing" {
            assert_eq!(outcome, Ok(Outcome::Stored { dimension: 1536 }));
            assert!(stored.is_some());
            continue;
        }
        if let Some(why) = ends {
            assert_eq!(outcome, Ok(Outcome::Skipped(why)), "{change}");
            if change == "vector landed" {
                assert!(stored.expect("kept").starts_with("[0.5,0.5,"), "{change}");
            } else {
                assert_eq!(stored, None, "{change}");
            }
            continue;
        }
        assert!(
            matches!(&outcome, Err(e) if e.contains("changed while")),
            "{change}: retried, got {outcome:?}"
        );
        assert_eq!(stored, None, "{change}");
        embedder.permits.add_permits(1);
        let again = restore_evidence(&service, evidence).await;
        assert_eq!(again, Ok(Outcome::Stored { dimension: 1536 }), "{change}");
        if change == "edited" {
            assert_eq!(embedder.seen(), ["caption before: edited", "caption after"]);
        }
    }
}

/// Make `claim` part of the plan of a workflow that opted out of embedding.
async fn opt_out_of_embedding(pool: &PgPool, claim: Uuid) {
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, embed_opt_out) \
         VALUES ($1, $2, 0, 'opted out', '{}'::jsonb, true)",
    )
    .bind(workflow)
    .bind(format!("opted-out-{}", workflow.simple()))
    .execute(pool)
    .await
    .expect("seed a workflow");
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'workflow', $3, 'claim', 'executes')",
    )
    .bind(Uuid::new_v4())
    .bind(workflow)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed its executes edge");
}

/// Text the claim job would not send to the provider is not sent for the claim's
/// evidence either, and nor is evidence of a kind a submission does not embed, even
/// for a job queued by hand: the job ends without a provider call.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_that_is_not_for_the_provider_is_never_sent_to_it(pool: PgPool) {
    use epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService;
    use epigraph_jobs::EvidenceEmbeddingOutcome as Outcome;

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let embedder = WatchedEmbedder::new(100);
    let service = EvidenceEmbeddingRestoreService::new(fx::scoped(&pool).await, embedder.clone());
    let sql = |sql: &'static str, id: Uuid| {
        let pool = pool.clone();
        async move {
            let done = sqlx::query(sql).bind(id).execute(&pool).await.expect(sql);
            assert_eq!(done.rows_affected(), 1, "PREMISE: {sql}");
        }
    };
    const OUTSIDE: &str = "not_in_embedded_population";
    for (case, why) in [
        ("sealed", OUTSIDE),
        ("retired", OUTSIDE),
        ("telemetry label", OUTSIDE),
        ("telemetry event", OUTSIDE),
        ("opted out", OUTSIDE),
        ("deleted", OUTSIDE),
        ("embedded", "already_embedded"),
        ("blank caption", "no_text"),
    ] {
        let claim = seed_subject(&pool, &world, &format!("not for the provider: {case}")).await;
        let evidence = seed_figure(&pool, claim, Some("a caption")).await;
        match case {
            "sealed" => {
                let plan = applied_seal_plan(&pool, &world, &[claim]).await;
                seal_through_routes(&pool, &world, plan, 1).await;
            }
            "retired" => sql("UPDATE claims SET is_current = false WHERE id = $1", claim).await,
            "telemetry label" => {
                sql(
                    "UPDATE claims SET labels = '{telemetry}' WHERE id = $1",
                    claim,
                )
                .await;
            }
            "telemetry event" => {
                sql(
                    "UPDATE claims SET properties = '{\"event\":\"x\"}' WHERE id = $1",
                    claim,
                )
                .await;
            }
            "opted out" => opt_out_of_embedding(&pool, claim).await,
            "deleted" => sql("DELETE FROM evidence WHERE id = $1", evidence).await,
            "embedded" => give_evidence_vectors(&pool, claim).await,
            _ => {
                sql(
                    "UPDATE evidence SET properties = jsonb_set(properties, '{caption}', '\"  \"') \
                      WHERE id = $1",
                    evidence,
                )
                .await;
            }
        }
        assert_eq!(
            restore_evidence(&service, evidence).await,
            Ok(Outcome::Skipped(why)),
            "{case}"
        );
    }
    let claim = seed_subject(&pool, &world, "evidence of other kinds").await;
    for kind in NOT_EMBEDDED {
        let evidence = seed_not_embedded(&pool, claim, kind).await;
        assert_eq!(
            restore_evidence(&service, evidence).await,
            Ok(Outcome::Skipped(OUTSIDE)),
            "{kind:?}"
        );
    }
    assert_eq!(embedder.seen(), Vec::<String>::new());
}

/// The store waits for a change of the claim that is still in flight, and sees
/// it: the claim's state is in another table than the vector, so only its lock
/// makes the check current.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_vector_waits_for_a_change_of_its_claim(pool: PgPool) {
    use epigraph_api::embedding_restore::EvidenceEmbeddingRestoreService;
    use epigraph_jobs::EvidenceEmbeddingOutcome as Outcome;

    let world = fx::World::seed(&pool).await;
    let claim = seed_subject(&pool, &world, "retired in flight").await;
    let evidence = seed_figure(&pool, claim, Some("its caption")).await;
    let mut change = pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(&mut *change)
        .await
        .expect("retire, uncommitted");

    let service =
        EvidenceEmbeddingRestoreService::new(fx::scoped(&pool).await, WatchedEmbedder::new(1));
    let mut run = Box::pin(restore_evidence(&service, evidence));
    let early = tokio::time::timeout(std::time::Duration::from_millis(1500), &mut run).await;
    assert!(early.is_err(), "the store did not wait: {early:?}");
    change.commit().await.expect("the change commits first");
    assert_eq!(
        in_time("the store, once the change committed", run).await,
        Ok(Outcome::Skipped("not_in_embedded_population"))
    );
    let after = evidence_vectors(&pool, claim).await;
    assert!(after.iter().all(|(_, has)| !has), "{after:?}");
}

/// The runner actually registers the handler — asserted against the source of
/// the one registration function and of the binary that calls it.
///
/// # Why a source-text assertion
///
/// The defect this pins was not a broken handler; it was a correct handler
/// that nothing registered, and every test that drives the handler directly —
/// including the two above — would pass just as well with the registration
/// deleted. Since operator decision D9 (batch W12a) the registration lives in
/// `src/jobs_drain.rs::build_job_runner` and only the `drain_jobs` timer binary
/// calls it (`bin/server.rs` runs no job runner at all); the drain's own suite
/// (`drain_jobs.rs`) drives the registration's provider gate behaviourally.
///
/// # Scope, stated so this is not mistaken for a parity ratchet
///
/// This pins ONE job type. It does not assert that every `EpiGraphJob` variant
/// has a registered handler; that broader property is not true today and
/// establishing it is a separate decision with its own owner.
#[test]
fn the_drain_registers_a_handler_for_the_job_the_unseal_enqueues() {
    const REGISTRATION: &str = include_str!("../src/jobs_drain.rs");
    const DRAIN_BIN: &str = include_str!("../src/bin/drain_jobs.rs");
    assert!(
        REGISTRATION.contains("ConfigurableEmbeddingHandler::new"),
        "jobs_drain.rs no longer constructs the embedding handler; the job unseal-commit \
         enqueues would go back to being a marker nothing drains"
    );
    assert!(
        REGISTRATION.contains("ClaimEmbeddingJobService::new"),
        "jobs_drain.rs no longer installs the production EmbeddingJobService; the handler is \
         generic and a different service would restore something else"
    );
    assert!(
        REGISTRATION.contains("may_restore_claim_embeddings"),
        "the registration is no longer gated on the provider; an unconditional one would let a \
         development-fallback embedder write the live vector column"
    );
    assert!(
        DRAIN_BIN.contains("jobs_drain::build_job_runner("),
        "the drain_jobs binary no longer calls the registration; the timer would drain nothing"
    );
}

/// The preview's KEPT list and the mutation's KEPT list are the SAME set
/// (ruling R-5), and every kept table is also one the preview names as
/// destroyed (its non-writer-owned rows are).
///
/// A table the mutation starts keeping without the preview saying so leaves
/// plaintext behind that the operator was told is destroyed.
#[test]
fn the_preview_names_exactly_the_tables_whose_writer_owned_rows_the_seal_keeps() {
    let told: std::collections::BTreeSet<&str> = routes::SEAL_KEEPS.iter().copied().collect();
    let done: std::collections::BTreeSet<&str> =
        epigraph_db::repos::privatization::SEAL_KEEPS_WRITER_OWNED
            .iter()
            .copied()
            .collect();
    assert_eq!(
        told, done,
        "the seal preview's kept-table list and the seal mutation's kept list disagree"
    );
    assert!(
        !told.is_empty(),
        "CALIBRATION: R-5 keeps outsider challenges, so the kept list is not empty"
    );
    let destroyed: std::collections::BTreeSet<&str> =
        routes::SEAL_DESTROYS.iter().copied().collect();
    assert!(
        told.is_subset(&destroyed),
        "a kept table is one whose OTHER rows the seal destroys: {told:?} vs {destroyed:?}"
    );
}

/// The preview names every table a REAL seal deletes from, and no other.
///
/// `routes::SEAL_DESTROYS` is what the operator is told a seal destroys. It is
/// compared with the DELETE statements the seal route actually runs, recorded
/// by a statement trigger on every table (it fires on a DELETE that matches no
/// row, so the fixture needs no row in each table). Comparing it with the repo
/// layer's constants would not see a DELETE written outside them. A table
/// deleted and not named is a loss the admin was not warned about; the reverse
/// is a warning about a loss that does not happen.
#[sqlx::test(migrations = "../../migrations")]
async fn the_preview_names_exactly_the_tables_the_seal_deletes(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "what a seal deletes").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    sqlx::raw_sql(
        "CREATE TABLE public.seal_delete_log (rel text PRIMARY KEY); \
         CREATE FUNCTION public.log_seal_delete() RETURNS trigger LANGUAGE plpgsql \
         SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ \
         BEGIN \
             INSERT INTO public.seal_delete_log VALUES (TG_TABLE_NAME) ON CONFLICT DO NOTHING; \
             RETURN NULL; \
         END $$; \
         DO $$ DECLARE t text; BEGIN \
             FOR t IN SELECT c.relname FROM pg_class c \
                       WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') \
                         AND NOT c.relispartition AND c.relname <> 'seal_delete_log' LOOP \
                 EXECUTE format('CREATE TRIGGER log_seal_delete AFTER DELETE ON public.%I \
                                 FOR EACH STATEMENT EXECUTE FUNCTION public.log_seal_delete()', t); \
             END LOOP; \
         END $$;",
    )
    .execute(&pool)
    .await
    .expect("record every DELETE");
    seal_through_routes(&pool, &world, plan, 1).await;

    let deleted: std::collections::BTreeSet<String> =
        sqlx::query_scalar("SELECT rel FROM public.seal_delete_log")
            .fetch_all(&pool)
            .await
            .expect("read the recorded DELETEs")
            .into_iter()
            .collect();
    let told: std::collections::BTreeSet<String> = routes::SEAL_DESTROYS
        .iter()
        .copied()
        .map(str::to_string)
        .collect();
    assert_eq!(
        told, deleted,
        "left: what the preview names; right: what the seal deleted from"
    );
}

// =========================================================================
// Every field of every lifecycle response (backlog bf85800e, F-PR18b-A1)
// =========================================================================

/// What a lifecycle response body must never name, and the check.
///
/// Ids are searched in hyphenated and plain form, content by its text. The
/// bodies are searched as SERIALIZED JSON, so a field added to any of these
/// responses later is covered without editing the test.
struct Forbidden {
    ids: Vec<(&'static str, Uuid)>,
    text: Vec<(&'static str, String)>,
}

impl Forbidden {
    /// The first forbidden thing `body` names, described, or `None`.
    fn first_named(&self, body: &serde_json::Value) -> Option<String> {
        let text = body.to_string();
        for (name, id) in &self.ids {
            for form in [id.hyphenated().to_string(), id.simple().to_string()] {
                if text.contains(&form) {
                    return Some(format!("{name} ({id})"));
                }
            }
        }
        self.text
            .iter()
            .find(|(_, content)| text.contains(content.as_str()))
            .map(|(name, _)| (*name).to_string())
    }

    fn assert_names_none(&self, surface: &str, body: &serde_json::Value) {
        if let Some(named) = self.first_named(body) {
            panic!("{surface}: {named} appears in the response body: {body}");
        }
    }
}

/// A response body as the wire carries it.
fn wire<T: serde::Serialize>(response: &T) -> serde_json::Value {
    serde_json::to_value(response).expect("the response serializes")
}

/// **Every field of every privatization LIFECYCLE response names only what
/// its reader may be told** (backlog bf85800e; the residual of tenancy
/// finding F-PR18b-A1, whose first discharge covered the preview, the item
/// pages, `GET /plans/:id` and `GET /plans` in
/// `privatization_routes.rs::every_plan_response_field_names_only_what_the_reader_can_read`).
///
/// One `seal` plan is walked through every remaining surface, each through
/// its ROUTE: approve (by a co-admin), apply, the seal manifest, the seal
/// commit, the unseal manifest, the unseal commit, revert, abort (of the
/// reverting plan), and the audit read (by the author and by the co-admin).
/// Each whole body is serialized and searched for what lies OUTSIDE the plan
/// and outside the reader's groups:
///
/// * a boundary edge from the selected claim, owned by another group;
/// * the claim at that edge's far end, and its content;
/// * that group, and its author;
/// * that group's evidence row held ON the selected claim (evidence can bear
///   on several claims, so the seal neither serves nor encrypts another
///   group's row), and its body.
///
/// The selected claim itself is deliberately one the reader can read (the
/// author's public claim, moved into the target group by the apply): whether
/// a lifecycle surface may name a selected claim the reader cannot read is
/// the item walk's rule, measured by the test cited above, and is not
/// re-decided here. Each absence is calibrated by the PRESENCE of the
/// readable counterpart in the same body (the plan id, the job id, the
/// selected claim, its content, its own evidence row, a non-zero count), so
/// an empty body cannot pass.
///
/// Like the test cited above it runs on `split_state`, whose scoped arm is
/// the harness superuser, so the row security of the handlers' reads is not
/// in play there and the handlers' own assembly is what is measured. The
/// audit read is ALSO driven through a state whose scoped arm is downgraded
/// to `epigraph_app`, unfiltered and keyed on an entity, so the audit policy
/// applies to the handler's own read (the policy's two arms in isolation are
/// `crates/epigraph-db/tests/privatization_authz.rs::privatization_audit_entity_rows_follow_the_callers_group_adminship`).
/// The seal and unseal manifests are read by the author only: after the
/// group-admin authority gate both read on the maintenance session, not under
/// the reader's row security, so which admin reads them does not change the
/// body.
///
/// # Verified to fail (mutations, each restored)
///
/// - Seal manifest: `SEAL_EVIDENCE_OWNER_PREDICATE` replaced by `true` -> the
///   manifest serves the held row and its body.
/// - Audit: `load_audit_conn`'s plan filter dropped -> the fixture audit row
///   of ANOTHER group's plan, naming the far-end claim, is served.
/// - Audit: `get_audit` reading on the maintenance session instead of
///   `read_as` -> the application-role reads serve that fixture row.
/// - Unseal manifest: `unseal_manifest_page_conn`'s plan filter dropped -> the
///   far-end claim's fixture ciphertext row (an item of that other plan) is
///   served.
/// - Seal manifest: `seal_manifest_page_conn`'s plan filter dropped -> the
///   far-end claim and its content are served.
/// - The fixed-shape bodies (`PlanStateResponse`, `DispatchResponse`,
///   `CommitResponse`) carry no entity field; [`Forbidden`] is calibrated
///   non-vacuous on each of them by injecting a forbidden id into the body.
#[sqlx::test(migrations = "../../migrations")]
async fn every_lifecycle_response_field_names_only_what_the_reader_can_read(pool: PgPool) {
    use axum::extract::{Path, Query, State};
    use axum::{Extension, Json};
    use epigraph_api::middleware::bearer::ViewerExtractor;
    use epigraph_db::visibility::Viewer;

    let subject_text = format!("bf85800e selected readable text {}", Uuid::new_v4());
    let held_text = format!("bf85800e another group's held evidence {}", Uuid::new_v4());
    let far_text = format!("bf85800e unreadable far-end text {}", Uuid::new_v4());

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let co_admin = fx::add_admin(&pool, world.target_group, "bf85800e-co").await;
    viewer_fixture::make_custodian(&pool, co_admin).await;
    let (outsider, elsewhere) =
        viewer_fixture::seed_agent_with_group(&pool, "bf85800e-elsewhere").await;

    let subject = seed_subject(&pool, &world, &subject_text).await;
    let own_evidence: Uuid =
        sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1 ORDER BY id LIMIT 1")
            .bind(subject)
            .fetch_one(&pool)
            .await
            .expect("the subject's own evidence row");
    let held = seed_held_body(&pool, subject, elsewhere, &held_text).await;
    let far = viewer_fixture::seed_group_claim(&pool, outsider, elsewhere, &far_text).await;
    let edge = viewer_fixture::seed_edge_owned_by(&pool, subject, far, "group", elsewhere).await;

    // ANOTHER group's sealed plan over the far-end claim: a plan row, its
    // item, an audit row naming the claim, and the claim's ciphertext row.
    // FIXTURE rows (triggers off, one superuser transaction), there so that a
    // surface which stops keying on ITS plan would name the far-end claim:
    // nothing below reads them on the unmutated code.
    let mut tx = pool.begin().await.expect("begin the other plan's fixture");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("fixture rows without the plan guards");
    let other_plan: Uuid = sqlx::query_scalar(
        "INSERT INTO privatization_plans (mode, target_group_id, selector, created_by, state) \
         VALUES ('seal', $1, '{}'::jsonb, $2, 'applied') RETURNING id",
    )
    .bind(elsewhere)
    .bind(outsider)
    .fetch_one(&mut *tx)
    .await
    .expect("the other group's plan");
    sqlx::query(
        "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, via, \
             before_visibility, before_owner_group_id, before_had_embedding, state) \
         VALUES ($1, 'claim', $2, 0, 'seed', 'group', $3, false, 'applied')",
    )
    .bind(other_plan)
    .bind(far)
    .bind(elsewhere)
    .execute(&mut *tx)
    .await
    .expect("its item");
    sqlx::query(
        "INSERT INTO privatization_audit (plan_id, actor_agent_id, action, kind, entity_id) \
         VALUES ($1, $2, 'item.seal', 'claim', $3)",
    )
    .bind(other_plan)
    .bind(outsider)
    .bind(far)
    .execute(&mut *tx)
    .await
    .expect("its audit row");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(far)
    .bind(elsewhere)
    .execute(&mut *tx)
    .await
    .expect("its ciphertext row");
    tx.commit().await.expect("commit the other plan's fixture");

    let forbidden = Forbidden {
        ids: vec![
            ("the other group's plan", other_plan),
            ("the boundary edge the reader cannot read", edge),
            ("the claim at that edge's far end", far),
            ("the other group", elsewhere),
            ("the other group's author", outsider),
            (
                "the other group's evidence held on the selected claim",
                held,
            ),
        ],
        text: vec![
            ("the far-end claim's content", far_text.clone()),
            ("the held evidence's body", held_text.clone()),
        ],
    };
    let state = fx::split_state(&pool).await;
    let viewer = |agent: Uuid| {
        let pool = pool.clone();
        async move {
            ViewerExtractor(
                Viewer::resolve(&pool, agent)
                    .await
                    .expect("resolve the reader's viewer"),
            )
        }
    };

    // ---- create (not a surface of this test; the cited test owns it) ----
    let (_, Json(preview)) = routes::create_plan(
        viewer(world.actor).await,
        State(state.clone()),
        Some(Extension(fx::auth_for(world.actor))),
        Json(routes::CreatePlanRequest {
            mode: Some("seal".to_string()),
            target_group_id: world.target_group,
            seeds: routes::PlanSeeds {
                ids: Some(routes::SeedIds {
                    claims: vec![subject],
                }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: None,
            pad_to: Some(i32::try_from(PAD_TO).unwrap()),
        }),
    )
    .await
    .expect("create the seal plan");
    let plan = preview.plan_id;
    let plan_text = plan.to_string();

    // A fixed-shape body: the plan id is present, nothing else is named.
    let fixed = |surface: &str, body: serde_json::Value, also: &[String]| {
        let text = body.to_string();
        assert!(
            text.contains(&plan_text) && also.iter().all(|a| text.contains(a.as_str())),
            "CALIBRATION: {surface} names the plan and {also:?}: {text}"
        );
        forbidden.assert_names_none(surface, &body);
        // The check is not vacuous on this body's shape.
        let mut injected = body.clone();
        injected["plan_id"] = serde_json::json!(edge);
        assert!(
            forbidden.first_named(&injected).is_some(),
            "CALIBRATION: a forbidden id injected into {surface} is caught"
        );
    };

    // ---- approve, by a co-admin ----
    let Json(approved) = routes::approve_plan(
        viewer(co_admin).await,
        State(state.clone()),
        Some(Extension(fx::auth_for(co_admin))),
        Path(plan),
    )
    .await
    .expect("a co-admin approves");
    fixed("POST /plans/:id/approve", wire(&approved), &[]);

    // ---- apply, then the job ----
    let (_, Json(applied)) = routes::apply_plan(
        viewer(world.actor).await,
        State(state.clone()),
        Some(Extension(fx::auth_for(world.actor))),
        Path(plan),
        Json(routes::ApplyRequest {
            plan_digest: preview.plan_digest.clone(),
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect("apply");
    fixed(
        "POST /plans/:id/apply",
        wire(&applied),
        &[applied.job_id.to_string()],
    );
    let scoped = fx::scoped(&pool).await;
    fx::run_apply(
        &scoped,
        &fx::apply_job(plan, world.actor, &applied.correlation_id),
        50,
    )
    .await
    .expect("the apply job runs");
    assert_eq!(fx::plan_state(&pool, plan).await, "applied");

    // ---- the seal manifest and commit ----
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("the seal manifest");
    let manifest_wire = wire(&manifest);
    let manifest_text = manifest_wire.to_string();
    assert!(
        manifest_text.contains(&subject.to_string())
            && manifest_text.contains(&subject_text)
            && manifest_text.contains(&own_evidence.to_string()),
        "CALIBRATION: the seal manifest serves the selected claim, its content and its own \
         evidence row: {manifest_text}"
    );
    forbidden.assert_names_none("GET /plans/:id/seal-manifest", &manifest_wire);

    let sealed = post_seal_commit(&pool, &world, plan, seal_body(&manifest).await)
        .await
        .expect("the seal commit");
    assert_eq!(
        sealed.committed, 1,
        "CALIBRATION: the seal commit sealed it"
    );
    fixed("POST /plans/:id/seal-commit", wire(&sealed), &[]);

    // ---- the unseal manifest and commit ----
    let unseal = fetch_unseal_manifest(&pool, &world, plan).await;
    let unseal_wire = wire(&unseal);
    assert!(
        unseal_wire.to_string().contains(&subject.to_string()),
        "CALIBRATION: the unseal manifest names the sealed claim: {unseal_wire}"
    );
    forbidden.assert_names_none("GET /plans/:id/unseal-manifest", &unseal_wire);
    assert_eq!(
        unseal.key_check.as_ref().map(|k| k.claim_id),
        Some(subject),
        "CALIBRATION: a key check was served, from this group's ciphertext"
    );

    // ---- the same manifest when it refuses, and when a claim is left open ----
    let bind_to = |group: Uuid| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .expect("the other group has no key epoch");
            sqlx::query("UPDATE claim_encryption SET group_id = $2 WHERE claim_id = $1")
                .bind(subject)
                .bind(group)
                .execute(&mut *tx)
                .await
                .expect("bind the ciphertext");
            tx.commit().await.expect("commit");
        }
    };
    bind_to(elsewhere).await;
    let refusing = fetch_unseal_manifest(&pool, &world, plan).await;
    assert!(
        refusing
            .seal_refusal
            .as_deref()
            .is_some_and(|r| r.contains(&subject.to_string())),
        "CALIBRATION: the refusal names the selected claim: {:?}",
        refusing.seal_refusal
    );
    forbidden.assert_names_none(
        "GET /plans/:id/unseal-manifest (seal_refusal)",
        &wire(&refusing),
    );
    bind_to(world.target_group).await;
    post_unseal_commit(&pool, &world, plan, unseal_body(&unseal, true))
        .await
        .expect("open it as a re-seal does");
    let half_open = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(half_open.left_open, [subject], "CALIBRATION");
    forbidden.assert_names_none(
        "GET /plans/:id/unseal-manifest (left_open)",
        &wire(&half_open),
    );
    seal_through_routes(&pool, &world, plan, 1).await;
    let unseal = fetch_unseal_manifest(&pool, &world, plan).await;

    let unsealed = post_unseal_commit(
        &pool,
        &world,
        plan,
        routes::UnsealCommitRequest {
            reseal: false,
            items: unseal.items.iter().map(unseal_entry).collect(),
        },
    )
    .await
    .expect("the unseal commit");
    assert_eq!(unsealed.committed, 1, "CALIBRATION: the unseal restored it");
    fixed("POST /plans/:id/unseal-commit", wire(&unsealed), &[]);

    // ---- revert, then abort the reverting plan ----
    let (_, Json(reverting)) = routes::revert_plan(
        viewer(world.actor).await,
        State(state.clone()),
        Some(Extension(fx::auth_for(world.actor))),
        Path(plan),
        Json(routes::RevertRequest {
            plan_digest: echoed_digest(&pool, plan).await,
        }),
    )
    .await
    .expect("revert");
    fixed(
        "POST /plans/:id/revert",
        wire(&reverting),
        &[reverting.job_id.to_string()],
    );
    let Json(aborted) = routes::abort_plan(
        viewer(world.actor).await,
        State(state.clone()),
        Some(Extension(fx::auth_for(world.actor))),
        Path(plan),
    )
    .await
    .expect("abort the reverting plan");
    assert_eq!(aborted.state, "failed");
    fixed("POST /plans/:id/abort", wire(&aborted), &[]);

    // ---- the audit read, by the author and by the co-admin ----
    for (who, reader) in [("the author", world.actor), ("a co-admin", co_admin)] {
        let Json(audit) = routes::get_audit(
            viewer(reader).await,
            State(state.clone()),
            Some(Extension(fx::auth_for(reader))),
            Query(routes::AuditQueryParams {
                plan_id: Some(plan),
                entity_id: None,
                since: None,
                limit: None,
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("{who}: the audit read is served: {e:?}"));
        assert!(
            audit
                .events
                .iter()
                .any(|e| e.entity_id == Some(subject) && e.plan_id == plan),
            "CALIBRATION: {who}'s audit names the selected claim's rows: {audit:?}"
        );
        forbidden.assert_names_none(&format!("{who}: GET /audit"), &wire(&audit));
    }

    // ---- the audit read under the APPLICATION role ----
    // `split_state`'s scoped arm is the harness superuser, so the loop above
    // measures the handler's own filters and not the row security its read
    // runs under. Here the scoped arm is downgraded to `epigraph_app` (the
    // maintenance arm stays attached, or the lifecycle answers 501), so the
    // audit policy applies to the handler's own read. Neither an UNFILTERED
    // read nor one keyed on the far-end claim may name the other group's
    // plan; the same reads keyed on nothing and on the selected claim still
    // serve this plan's rows (the calibration).
    let app_state = {
        let url = viewer_fixture::database_url_for(&pool).await;
        let scoped = epigraph_db::ScopedPool::connect_downgraded_for_tests(
            &url,
            epigraph_db::SessionGucMode::Session,
            "epigraph_app",
        )
        .await
        .expect("an application-role scoped pool")
        .with_maintenance_pool(pool.clone());
        let raw = viewer_fixture::downgraded_pool(&pool, "epigraph_app").await;
        let mut app_state =
            epigraph_api::AppState::with_db(raw, epigraph_api::ApiConfig::default());
        app_state.scoped = Some(scoped);
        app_state
    };
    for (who, reader) in [("the author", world.actor), ("a co-admin", co_admin)] {
        let mut reads = Vec::new();
        for entity_id in [None, Some(subject), Some(far)] {
            let Json(audit) = routes::get_audit(
                viewer(reader).await,
                State(app_state.clone()),
                Some(Extension(fx::auth_for(reader))),
                Query(routes::AuditQueryParams {
                    plan_id: None,
                    entity_id,
                    since: None,
                    limit: None,
                }),
            )
            .await
            .unwrap_or_else(|e| {
                panic!("{who}: the app-role audit read ({entity_id:?}) is served: {e:?}")
            });
            reads.push((entity_id, audit));
        }
        for (entity_id, audit) in &reads {
            let surface = format!("{who}: GET /audit?entity_id={entity_id:?} (app role)");
            if *entity_id == Some(far) {
                assert!(
                    audit.events.is_empty(),
                    "{surface} serves no row: {audit:?}"
                );
            } else {
                assert!(
                    audit
                        .events
                        .iter()
                        .any(|e| e.entity_id == Some(subject) && e.plan_id == plan),
                    "CALIBRATION: {surface} names the selected claim's rows: {audit:?}"
                );
            }
            forbidden.assert_names_none(&surface, &wire(audit));
        }
    }
}

// ── resolutions of what is sealed (migration 471) ─────────────────────────

/// Every text and JSON value of every table a resolution writes to, as one
/// string per row, on the superuser connection.
async fn every_word(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "claims",
        "claim_versions",
        "evidence",
        "reasoning_traces",
        "challenges",
        "claim_resolutions",
        "learning_events",
        "events",
        "security_events",
        "edges",
    ] {
        let of: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT '{table} ' || to_jsonb(t)::text FROM {table} t"
        ))
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| panic!("read {table}: {e}"));
        rows.extend(of);
    }
    rows
}

/// Sealing a claim takes the words of every resolution that names it, in
/// whatever group it lives, and of the resolutions about those; the record,
/// and which resolution stands, stay. What an outsider wrote stays too (ruling
/// R-5), and a claim's resolution that names nothing sealed is not touched.
#[sqlx::test(migrations = "../../migrations")]
async fn nothing_a_resolution_said_of_a_sealed_claim_stays_readable(pool: PgPool) {
    use epigraph_db::{ChallengeRepository, ResolutionRepository, ResolutionSubject};
    use epigraph_service::resolutions::{resolve, Decision, Resolved};

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    // The application role, as served: an outsider's challenge is its own row.
    let url = viewer_fixture::database_url_for(&pool).await;
    let app = epigraph_db::ScopedPool::connect_downgraded_for_tests(
        &url,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role pool");
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "seal-outsider").await;
    // The resolver of the conflict has a group of its own, where the seal
    // leaves a resolution that names claims private in two groups.
    let (colleague, _) = viewer_fixture::seed_human_operator(&pool, "seal-colleague").await;
    let elsewhere = viewer_fixture::verb_team_group(&pool, "seal-elsewhere", colleague).await;
    let own = |claim: Uuid| {
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(world.target_group)
            .execute(&pool)
    };
    let sealed = seed_subject(&pool, &world, "the sealed words").await;
    let bystander = seed_subject(&pool, &world, "another claim").await;
    for claim in [sealed, bystander] {
        own(claim).await.expect("own it");
    }
    let far =
        viewer_fixture::seed_group_claim(&pool, world.actor, elsewhere, "of another group").await;

    let challenge = |by: Uuid, claim: Uuid, words: &'static str| {
        let (pool, app) = (&pool, &app);
        async move {
            let v = epigraph_db::visibility::Viewer::resolve(pool, by)
                .await
                .expect("viewer");
            let mut tx = app.begin_as(&v).await.expect("begin");
            let id = ChallengeRepository::create(&mut *tx, claim, Some(by), "factual_error", words)
                .await
                .expect("challenge");
            tx.commit().await.expect("commit");
            id
        }
    };
    let act = |by: Uuid, subject: ResolutionSubject, verdict: &'static str| {
        let (pool, app) = (&pool, &app);
        async move {
            let v = epigraph_db::visibility::Viewer::resolve(pool, by)
                .await
                .expect("viewer");
            let mut tx = app.begin_as(&v).await.expect("begin");
            let details = serde_json::json!({ "note": "LEAK in the details" });
            let r: Resolved = resolve(
                &mut tx,
                &v,
                None,
                by,
                subject,
                Decision {
                    verdict,
                    reasoning: Some("LEAK in the reasons"),
                    evidence: Some("LEAK in the evidence"),
                    details: matches!(subject, ResolutionSubject::Challenge(_)).then_some(&details),
                },
            )
            .await
            .expect("resolves");
            tx.commit().await.expect("commit");
            r
        }
    };

    // Answered before 471, by an insider and by an outsider; then twice more,
    // and the dispute settled; then a conflict with another group's claim.
    let insider = challenge(world.actor, sealed, "LEAK by an insider").await;
    let outside = challenge(outsider, sealed, "kept: the outsider's own words").await;
    sqlx::query(
        "UPDATE challenges SET state = 'rejected', resolved_by = $2, resolved_at = now(), \
                resolution_details = '{\"old\": \"LEAK from before\"}' WHERE id = $1",
    )
    .bind(insider)
    .bind(world.actor)
    .execute(&pool)
    .await
    .expect("an old answer");
    act(
        world.actor,
        ResolutionSubject::Challenge(insider),
        "accepted",
    )
    .await;
    let first = act(
        world.actor,
        ResolutionSubject::Challenge(outside),
        "accepted",
    )
    .await;
    let second = act(
        world.actor,
        ResolutionSubject::Challenge(outside),
        "rejected",
    )
    .await;
    let dispute = second.filed_challenge_ids[0];
    let judged = act(
        world.actor,
        ResolutionSubject::Challenge(dispute),
        "accepted",
    )
    .await;
    let on_it = challenge(
        world.actor,
        judged.resolution_claim_id,
        "LEAK in a challenge",
    )
    .await;
    act(
        colleague,
        ResolutionSubject::Conflict {
            a: far,
            b: sealed,
            winner: sealed,
        },
        "accepted",
    )
    .await;
    let about_bystander = challenge(outsider, bystander, "kept").await;
    let untouched = act(
        world.actor,
        ResolutionSubject::Challenge(about_bystander),
        "accepted",
    )
    .await;

    let record = || async {
        let states: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, state FROM challenges WHERE id <> $1 AND state <> 'withdrawn' ORDER BY id",
        )
        .bind(insider)
        .fetch_all(&pool)
        .await
        .expect("states");
        let v = epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
            .await
            .expect("viewer");
        let mut read = app.read_as(&v).await.expect("read");
        let mut stands = Vec::new();
        for r in [&first, &second, &judged, &untouched] {
            let r = r.resolution_claim_id;
            let shown = ResolutionRepository::for_claim(&mut read, &v, r)
                .await
                .expect("views");
            stands.push((
                r,
                shown
                    .iter()
                    .find(|x| x.resolution_claim_id == r)
                    .map(|x| (x.in_force, x.disputed)),
            ));
        }
        (states, stands)
    };
    let before = record().await;
    let named = every_word(&pool).await;
    for what in [
        "reasons",
        "evidence",
        "details",
        "insider",
        "before",
        "a challenge",
    ] {
        assert!(
            named.iter().any(|r| r.contains("LEAK") && r.contains(what)),
            "CALIBRATION: {what} is there to lose"
        );
    }

    let plan = applied_seal_plan(&pool, &world, &[sealed]).await;
    seal_through_routes(&pool, &world, plan, 1).await;

    let left: Vec<String> = every_word(&pool)
        .await
        .into_iter()
        .filter(|r| {
            // The bystander's resolution and challenge are not the seal's.
            r.contains("LEAK")
                && ![untouched.resolution_claim_id, about_bystander]
                    .iter()
                    .any(|id| r.contains(&id.to_string()))
        })
        .collect();
    assert!(left.is_empty(), "{left:#?}");
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT explanation FROM challenges WHERE challenger_id = $1 ORDER BY explanation",
    )
    .bind(outsider)
    .fetch_all(&pool)
    .await
    .expect("the outsider's");
    assert_eq!(kept, ["kept", "kept: the outsider's own words"]);
    assert!(
        every_word(&pool)
            .await
            .iter()
            .any(|r| r.contains("LEAK") && r.contains(&untouched.resolution_claim_id.to_string())),
        "a resolution that names nothing sealed keeps its words"
    );
    assert_eq!(record().await, before, "the seal decides nothing");
    assert!(before
        .0
        .iter()
        .any(|(id, s)| *id == on_it && s == "pending"));
}

/// The author-loss acknowledgement given in an apply request is recorded on the
/// plan, so the job it dispatches finds it there and runs.
///
/// Walked through the routes from create to the finished job, because the two
/// halves live in different processes: the route is what receives the
/// acknowledgement and the job's fifth condition is what reads it off the row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_acknowledged_author_loss_is_recorded_and_the_apply_runs(pool: PgPool) {
    use axum::extract::{Path, State};
    use axum::{Extension, Json};
    use epigraph_api::middleware::bearer::ViewerExtractor;
    use epigraph_db::visibility::Viewer;

    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let co_admin = fx::add_admin(&pool, world.target_group, "author-loss-approver").await;
    viewer_fixture::make_custodian(&pool, co_admin).await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "losing-author").await;
    let claim = viewer_fixture::seed_public_claim(&pool, outsider, "somebody else's text").await;

    let preview = seal_preview(&pool, &world, &[claim]).await;
    let plan = preview.plan_id;
    assert_eq!(
        preview.counts.authors_losing_own_claims, 1,
        "CALIBRATION: the seal must cost the outside author access to their claim"
    );
    let state = fx::split_state(&pool).await;
    let viewer = |agent: Uuid| {
        let pool = pool.clone();
        async move { ViewerExtractor(Viewer::resolve(&pool, agent).await.expect("viewer")) }
    };
    let _ = routes::approve_plan(
        viewer(co_admin).await,
        State(state.clone()),
        Some(Extension(fx::auth_for(co_admin))),
        Path(plan),
    )
    .await
    .expect("a co-admin approves");
    let recorded = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT acknowledge_author_loss FROM privatization_plans WHERE id = $1",
        )
        .bind(plan)
        .fetch_one(&pool)
        .await
        .expect("read the acknowledgement")
    };

    let mut dispatched = None;
    for (acknowledge_author_loss, accepted) in
        [(None, false), (Some(false), false), (Some(true), true)]
    {
        let outcome = routes::apply_plan(
            viewer(world.actor).await,
            State(state.clone()),
            Some(Extension(fx::auth_for(world.actor))),
            Path(plan),
            Json(routes::ApplyRequest {
                plan_digest: preview.plan_digest.clone(),
                acknowledge_author_loss,
            }),
        )
        .await;
        assert_eq!(
            recorded().await,
            accepted,
            "only an accepted acknowledgement is recorded ({acknowledge_author_loss:?})"
        );
        match outcome {
            Ok((_, Json(applied))) => dispatched = Some(applied),
            Err(ApiError::PreconditionRequired { reason }) => {
                assert!(!accepted, "{reason}");
                assert!(reason.contains("acknowledge_author_loss"), "{reason}");
            }
            Err(other) => panic!("{acknowledge_author_loss:?}: {other:?}"),
        }
    }

    let applied = dispatched.expect("the acknowledged apply is dispatched");
    fx::run_apply(
        &fx::scoped(&pool).await,
        &fx::apply_job(plan, world.actor, &applied.correlation_id),
        50,
    )
    .await
    .expect("the job finds the acknowledgement on the row");
    assert_eq!(fx::plan_state(&pool, plan).await, "applied");
}

// ---------------------------------------------------------------------------
// What a seal-commit is checked against, and the re-seal.
// ---------------------------------------------------------------------------

/// Retire the group's active epoch and open `next`, on `conn`.
async fn rotate_to(conn: &mut sqlx::PgConnection, group: Uuid, next: i32) {
    sqlx::query(
        "UPDATE group_key_epochs SET status = 'retired', retired_at = now() \
          WHERE group_id = $1 AND status = 'active'",
    )
    .bind(group)
    .execute(&mut *conn)
    .await
    .expect("retire the active epoch");
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(group)
        .bind(next)
        .execute(&mut *conn)
        .await
        .expect("open the next epoch");
}

async fn sealed_rows(pool: &PgPool, claims: &[Uuid]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = ANY($1)")
        .bind(claims)
        .fetch_one(pool)
        .await
        .expect("count ciphertext rows")
}

/// Drive `commit` until some session waits on a lock, and fail if it finishes
/// first. Returns the future, still pending.
async fn until_it_waits<F>(pool: &PgPool, commit: F) -> std::pin::Pin<Box<F>>
where
    F: std::future::Future<Output = Result<routes::CommitResponse, ApiError>>,
{
    let mut commit = Box::pin(commit);
    for _ in 0..500 {
        if let Ok(done) =
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut commit).await
        {
            panic!(
                "the commit did not wait for the other writer: {:?}",
                done.map(|r| r.committed)
            );
        }
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waits {
            return commit;
        }
    }
    panic!("the commit never reached a lock");
}

/// Make a plan older than its preview's lifetime.
async fn expire(pool: &PgPool, plan: Uuid) {
    let done = sqlx::query(
        "UPDATE privatization_plans SET created_at = created_at - interval '3 days' WHERE id = $1",
    )
    .bind(plan)
    .execute(pool)
    .await
    .expect("age the plan");
    assert_eq!(done.rows_affected(), 1);
}

/// The client states the epoch it encrypted under, and only the active one is
/// stored: the server cannot tell from a ciphertext which key made it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commit_made_under_a_retired_epoch_is_refused_and_seals_nothing(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "sealed under a key that moved on").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let body = seal_body(&manifest).await;

    // The rotation is in flight when the commit arrives, so the commit waits for
    // it and then answers for the epoch it left behind.
    let mut rotation = pool.begin().await.expect("begin");
    rotate_to(&mut rotation, world.target_group, 1).await;
    let commit = until_it_waits(&pool, post_seal_commit(&pool, &world, plan, body)).await;
    rotation.commit().await.expect("the rotation commits first");
    let err = in_time("the commit, once the other writer was done", commit)
        .await
        .expect_err("epoch 0 is no longer active");
    assert!(
        matches!(&err, ApiError::Conflict { reason } if reason.contains("epoch 0")),
        "expected a 409 naming the epoch, got {err:?}"
    );
    assert_eq!(sealed_rows(&pool, &[claim]).await, 0);

    // CONTROL: the same claim seals under the epoch a fresh manifest gives.
    seal_through_routes(&pool, &world, plan, 1).await;
    let stored: i32 = sqlx::query_scalar("SELECT epoch FROM claim_encryption WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read the stored epoch");
    assert_eq!(stored, 1);
}

/// A value edited after the manifest was served is kept, not blanked: the seal
/// replaces only what the client encrypted. One case per value it blanks.
#[sqlx::test(migrations = "../../migrations")]
async fn a_value_edited_after_the_manifest_makes_the_commit_stale(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "the first text").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    for (edit, kept) in [
        (
            "UPDATE claims SET content = 'the second text' WHERE id = $1",
            "SELECT content = 'the second text' FROM claims WHERE id = $1",
        ),
        (
            "UPDATE claims SET labels = ARRAY['later'] WHERE id = $1",
            "SELECT labels = ARRAY['later'] FROM claims WHERE id = $1",
        ),
        (
            "UPDATE claims SET properties = '{\"later\": 1}' WHERE id = $1",
            "SELECT properties = '{\"later\": 1}' FROM claims WHERE id = $1",
        ),
        (
            "UPDATE claim_versions SET content = 'the second version' WHERE claim_id = $1",
            "SELECT content = 'the second version' FROM claim_versions WHERE claim_id = $1",
        ),
        (
            "UPDATE evidence SET raw_content = 'the second body' WHERE claim_id = $1",
            "SELECT raw_content = 'the second body' FROM evidence WHERE claim_id = $1",
        ),
        (
            "UPDATE evidence SET properties = '{\"later\": 2}' WHERE claim_id = $1",
            "SELECT properties = '{\"later\": 2}' FROM evidence WHERE claim_id = $1",
        ),
    ] {
        let manifest = fetch_seal_manifest(&pool, &world, plan)
            .await
            .expect("seal manifest");
        let body = seal_body(&manifest).await;
        let done = sqlx::query(edit)
            .bind(claim)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{edit}: {e}"));
        assert_eq!(done.rows_affected(), 1, "CALIBRATION: {edit}");

        let err = post_seal_commit(&pool, &world, plan, body)
            .await
            .map(|r| r.committed)
            .expect_err(edit);
        assert!(
            matches!(&err, ApiError::Conflict { reason } if reason.contains("digest")),
            "{edit}: expected a stale-digest 409, got {err:?}"
        );
        let kept_it: bool = sqlx::query_scalar(kept)
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect(kept);
        assert!(kept_it, "{edit}: the later value must survive");
        assert_eq!(sealed_rows(&pool, &[claim]).await, 0, "{edit}");
    }

    // CONTROL: with the values left alone the commit seals.
    seal_through_routes(&pool, &world, plan, 1).await;
}

/// An evidence row another session is adding when the commit arrives is waited
/// for and then seen, so it cannot be left in plaintext under the sealed claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_row_in_flight_at_the_commit_makes_it_stale(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject that gains evidence").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let body = seal_body(&manifest).await;

    let mut writer = pool.begin().await.expect("begin the evidence writer");
    sqlx::query(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id) \
         VALUES ($1, 'document', 'arrives during the seal', $2)",
    )
    .bind(
        blake3::hash(b"arrives during the seal")
            .as_bytes()
            .as_slice(),
    )
    .bind(claim)
    .execute(&mut *writer)
    .await
    .expect("evidence, uncommitted");
    let commit = until_it_waits(&pool, post_seal_commit(&pool, &world, plan, body)).await;
    writer.commit().await.expect("the evidence commits first");

    let err = in_time("the commit, once the other writer was done", commit)
        .await
        .expect_err("the set grew");
    assert!(
        matches!(&err, ApiError::Conflict { .. }),
        "expected a 409, got {err:?}"
    );
    assert_eq!(sealed_rows(&pool, &[claim]).await, 0);

    // A fresh manifest covers the new row, and the seal takes it too.
    seal_through_routes(&pool, &world, plan, 1).await;
    let plain: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence e WHERE e.claim_id = $1 \
           AND NOT EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id)",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("count plaintext evidence");
    assert_eq!(plain, 0);
}

/// An OAuth client for provenance rows to name.
async fn ledger_client(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES (gen_random_uuid()::text, 'ledger-writer', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now()) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("an oauth client")
}

/// A patch row about `claim` in the provenance ledger.
async fn ledger_patch(pool: &PgPool, claim: Uuid, payload: &serde_json::Value) {
    let client = ledger_client(pool).await;
    epigraph_db::ProvenanceRepository::append(
        pool,
        "claim",
        claim,
        "patch",
        client,
        client,
        &[client],
        "auto_policy",
        &[7; 32],
        &[],
        Uuid::new_v4(),
        &["claims:write".to_string()],
        Some(payload),
    )
    .await
    .expect("a ledger row");
}

/// A server that cannot sign serves no seal manifest for a claim with
/// provenance rows, and opens no such claim for a re-seal it could not finish.
/// The plain unseal needs no key of the server's.
#[sqlx::test(migrations = "../../migrations")]
async fn provenance_rows_are_sealed_and_resealed_only_by_a_server_that_signs(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "with a patch row").await;
    ledger_patch(&pool, claim, &serde_json::json!([7])).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;

    let refused = fetch_seal_manifest(&pool, &world, plan)
        .await
        .map(|m| m.items.len())
        .expect_err("no signing key");
    assert!(
        matches!(&refused, ApiError::Conflict { reason } if reason.starts_with("SLP03: ")),
        "{refused:?}"
    );

    let server = fx::register_server_key(&pool).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(manifest.seal_refusal, None, "CALIBRATION");

    // The server now runs with no key; the one it sealed with is on record.
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from, valid_until) \
         SELECT id, public_key, 'signing', 'rotated', created_at, clock_timestamp() \
           FROM agents WHERE id = $1",
    )
    .bind(server)
    .execute(&pool)
    .await
    .expect("record the old key");
    sqlx::query("UPDATE agents SET public_key = decode(repeat('5a', 32), 'hex') WHERE id = $1")
        .bind(server)
        .execute(&pool)
        .await
        .expect("replace the key");
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    let reason = manifest.seal_refusal.as_deref().expect("a refusal");
    assert!(reason.starts_with("SLP03: "), "{reason}");
    let refused = post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true))
        .await
        .map(|r| r.committed)
        .expect_err("a re-seal that could not finish");
    assert!(
        matches!(&refused, ApiError::Conflict { reason } if reason.contains("SLP03: ")),
        "{refused:?}"
    );
    assert_eq!(sealed_rows(&pool, &[claim]).await, 1);

    let mut changed = unseal_body(&manifest, false);
    changed.items[0].properties["$sealed_provenance"]["rows"][0]["payload"] =
        serde_json::json!("[8]");
    let refused = post_unseal_commit(&pool, &world, plan, changed)
        .await
        .map(|r| r.committed)
        .expect_err("not the seal's rows");
    assert!(
        matches!(&refused, ApiError::Conflict { reason } if reason.starts_with("SLP01: ")),
        "{refused:?}"
    );
    unseal_through_routes(&pool, &world, plan, 1).await;
}

/// A provenance row another session is adding when the commit arrives, about
/// the claim or about its evidence, is waited for and then seen: the seal takes
/// no ledger row the client did not encrypt.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ledger_row_in_flight_at_the_commit_makes_it_stale(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a subject that gains a ledger row").await;
    let evidence: Uuid = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("the subject's evidence");
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let client = ledger_client(&pool).await;
    fx::register_server_key(&pool).await;

    for (kind, record) in [("claim", claim), ("evidence", evidence)] {
        let manifest = fetch_seal_manifest(&pool, &world, plan)
            .await
            .expect("seal manifest");
        let body = seal_body(&manifest).await;

        let mut writer = pool.begin().await.expect("begin the ledger writer");
        let row: Uuid = sqlx::query_scalar(
            "INSERT INTO provenance_log \
                 (record_type, record_id, action, submitted_by, principal_id, \
                  authorization_chain, authorization_type, content_hash, provenance_sig, \
                  token_jti, scopes_used, patch_payload) \
             VALUES ($1, $2, 'patch', $3, $3, ARRAY[$3], 'auto_policy', '\\x07'::bytea, \
                     '\\x'::bytea, gen_random_uuid(), ARRAY['claims:write'], '[7]') RETURNING id",
        )
        .bind(kind)
        .bind(record)
        .bind(client)
        .fetch_one(&mut *writer)
        .await
        .expect("a ledger row, uncommitted");
        let commit = until_it_waits(&pool, post_seal_commit(&pool, &world, plan, body)).await;
        writer.commit().await.expect("the ledger row commits first");

        let err = in_time("the commit, once the other writer was done", commit)
            .await
            .expect_err("the set grew");
        assert!(
            matches!(&err, ApiError::Conflict { reason } if reason.contains("digest")),
            "{kind}: expected a stale-digest 409, got {err:?}"
        );
        assert_eq!(sealed_rows(&pool, &[claim]).await, 0, "{kind}");
        let kept: bool = sqlx::query_scalar(
            "SELECT patch_payload = '[7]' AND content_hash = '\\x07' FROM provenance_log \
              WHERE id = $1",
        )
        .bind(row)
        .fetch_one(&pool)
        .await
        .expect("the late row");
        assert!(kept, "{kind}: a refused commit changes no ledger row");
    }

    // CONTROL: a fresh manifest carries both rows, and the seal takes them.
    seal_through_routes(&pool, &world, plan, 1).await;
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM provenance_log \
          WHERE record_id = ANY($1) AND patch_payload = '[7]'",
    )
    .bind(vec![claim, evidence])
    .fetch_one(&pool)
    .await
    .expect("count the ledger rows");
    assert_eq!(open, 0);
}

/// A commit delivered twice seals once and says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_commit_delivered_twice_is_a_no_op_the_second_time(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "sealed once").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let first = post_seal_commit(&pool, &world, plan, seal_body(&manifest).await)
        .await
        .expect("the first delivery");
    assert_eq!((first.committed, first.already_done), (1, 0));
    let again = post_seal_commit(&pool, &world, plan, seal_body(&manifest).await)
        .await
        .expect("the second delivery");
    assert_eq!((again.committed, again.already_done), (0, 1));
}

/// The digest of the served values is given to the caller and written nowhere:
/// whoever holds it can test a guess at the plaintext.
#[sqlx::test(migrations = "../../migrations")]
async fn the_manifest_digest_is_in_no_audit_row(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "a guessable text").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let bare = manifest
        .manifest_digest
        .strip_prefix("b3:")
        .expect("the digest's wire form")
        .to_string();
    assert_eq!(manifest_reads(&pool, plan, "plan.seal_manifest").await, 1);
    let holding: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM privatization_audit a WHERE strpos(a::text, $1) > 0) \
              + (SELECT count(*) FROM security_events s WHERE strpos(s::text, $1) > 0)",
    )
    .bind(&bare)
    .fetch_one(&pool)
    .await
    .expect("search the audit rows");
    assert_eq!(holding, 0);
}

/// An expired plan re-seals what it sealed before, and nothing else.
///
/// The claims a re-seal opened would otherwise stay in plaintext for good when
/// the plan is older than a preview lives, which every rotation makes likely.
#[sqlx::test(migrations = "../../migrations")]
async fn an_expired_plan_reseals_what_it_sealed_before_and_nothing_else(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let sealed = seed_subject(&pool, &world, "sealed, then opened").await;
    let never = seed_subject(&pool, &world, "never sealed").await;
    let plan = applied_seal_plan(&pool, &world, &[sealed, never]).await;

    // Seal one of the two.
    let mut manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");
    let first = manifest.items.iter().map(|i| i.claim_id).min().unwrap();
    let page = fetch_seal_manifest_page(&pool, &world, plan, None, Some(1))
        .await
        .expect("a page of one");
    assert_eq!(page.items[0].claim_id, first);
    let other = if first == sealed { never } else { sealed };
    assert_eq!(
        post_seal_commit(&pool, &world, plan, seal_body(&page).await)
            .await
            .expect("seal the page")
            .committed,
        1
    );

    expire(&pool, plan).await;
    // The server says up front that this claim can be sealed again.
    let open = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(open.seal_refusal, None);
    assert_eq!(open.active_epoch, Some(0));
    unseal_through_routes(&pool, &world, plan, 1).await;

    let expired = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("the claim sealed before is still served");
    assert_eq!(
        expired.items.iter().map(|i| i.claim_id).collect::<Vec<_>>(),
        [first],
        "and only that one"
    );

    // A commit naming the claim that was never sealed is the 410 it always was.
    manifest.items.retain(|i| i.claim_id == other);
    let err = post_seal_commit(&pool, &world, plan, seal_body(&manifest).await)
        .await
        .map(|r| r.committed)
        .expect_err("never sealed, and the preview expired");
    assert!(matches!(&err, ApiError::Gone { .. }), "got {err:?}");

    assert_eq!(
        post_seal_commit(&pool, &world, plan, seal_body(&expired).await)
            .await
            .expect("the re-seal")
            .committed,
        1
    );
    assert_eq!(sealed_rows(&pool, &[first]).await, 1);
    assert_eq!(sealed_rows(&pool, &[other]).await, 0);
}

/// A plan nothing of which was sealed keeps its expiry.
#[sqlx::test(migrations = "../../migrations")]
async fn an_expired_plan_that_sealed_nothing_serves_no_manifest(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "never sealed").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    expire(&pool, plan).await;
    let err = fetch_seal_manifest(&pool, &world, plan)
        .await
        .map(|m| m.items.len())
        .expect_err("an expired preview");
    assert!(matches!(&err, ApiError::Gone { .. }), "got {err:?}");
}

/// The unseal manifest says when its claims could not be sealed again, so a
/// client can stop before it opens any of them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_unseal_manifest_says_when_there_is_no_epoch_to_reseal_under(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "sealed, with no key to go to").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    sqlx::query(
        "UPDATE group_key_epochs SET status = 'retired', retired_at = now() WHERE group_id = $1",
    )
    .bind(world.target_group)
    .execute(&pool)
    .await
    .expect("retire the only epoch");
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(manifest.active_epoch, None);
    assert!(
        manifest
            .seal_refusal
            .as_deref()
            .is_some_and(|r| r.contains("no active key epoch")),
        "{:?}",
        manifest.seal_refusal
    );
    assert_eq!(
        manifest.items.len(),
        1,
        "it is still served: unsealing stays open"
    );
}

/// `reseal_opened_only` serves the claims a re-seal opened and nothing sealed
/// since. A claim an admin unsealed for good is not among them, nor is one that was
/// never opened; the plain seal manifest still serves the first.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reseal_is_served_only_the_claims_a_reseal_opened(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let halfway = seed_subject(&pool, &world, "opened by a re-seal").await;
    let on_purpose = seed_subject(&pool, &world, "opened for good").await;
    let shut = seed_subject(&pool, &world, "never opened").await;
    let plan = applied_seal_plan(&pool, &world, &[halfway, on_purpose, shut]).await;
    seal_through_routes(&pool, &world, plan, 3).await;
    for (claim, reseal) in [(halfway, true), (on_purpose, false)] {
        let mut manifest = fetch_unseal_manifest(&pool, &world, plan).await;
        manifest.items.retain(|i| i.claim_id == claim);
        post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, reseal))
            .await
            .expect("open one claim");
    }
    let served = |reseal_opened_only: bool| {
        let (pool, world) = (&pool, &world);
        async move {
            let query = routes::ManifestQuery {
                cursor: None,
                limit: None,
                reseal_opened_only,
            };
            let manifest = query_seal_manifest(pool, world, plan, query)
                .await
                .expect("the seal manifest");
            let mut ids: Vec<Uuid> = manifest.items.iter().map(|i| i.claim_id).collect();
            ids.sort_unstable();
            ids
        }
    };
    assert_eq!(served(true).await, [halfway]);
    let plain = served(false).await;
    assert!(plain.contains(&on_purpose), "{plain:?}");
    // The plan's age changes neither answer.
    expire(&pool, plan).await;
    assert_eq!(served(true).await, [halfway]);
}

/// Every value an unseal restores has to be in the request, and so has the name of
/// the ciphertext it came from. A field left out
/// would be restored empty, over the only copy there is.
#[test]
fn an_unseal_commit_entry_names_every_value_it_restores() {
    let full = serde_json::json!({
        "claim_id": Uuid::nil(),
        "epoch": 0,
        "ciphertext_digest": "b3:",
        "content": "text",
        "content_hash_b64": "",
        "labels": [],
        "properties": {},
        "versions": [{"id": Uuid::nil(), "content": "v"}],
        "evidence": [{"id": Uuid::nil(), "raw_content": null, "properties": {}}],
    });
    let parse = |v: &serde_json::Value| {
        serde_json::from_value::<routes::UnsealCommitEntry>(v.clone()).map(|_| ())
    };
    parse(&full).expect("CALIBRATION: the full entry parses, a null body included");
    for field in [
        "epoch",
        "ciphertext_digest",
        "content",
        "labels",
        "properties",
        "versions",
        "evidence",
    ] {
        let mut partial = full.clone();
        partial.as_object_mut().unwrap().remove(field);
        let err = parse(&partial).expect_err(field).to_string();
        assert!(err.contains(field), "{field}: {err}");
    }
    for field in ["raw_content", "properties"] {
        let mut partial = full.clone();
        partial["evidence"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        let err = parse(&partial).expect_err(field).to_string();
        assert!(err.contains(field), "evidence.{field}: {err}");
    }
}

// ---------------------------------------------------------------------------
// A re-seal opens only what it can seal again.
// ---------------------------------------------------------------------------

/// Hand `claims` to `group`, as another group's restrict apply does.
async fn re_own(conn: &mut sqlx::PgConnection, claims: &[Uuid], group: Uuid) {
    let moved = epigraph_db::repos::privatization::PrivatizationRepository::restrict_claims_conn(
        conn, claims, group,
    )
    .await
    .expect("the re-own");
    assert_eq!(moved, claims, "PREMISE: the re-own moved the row");
}

/// The unseal-commit a manifest page describes.
fn unseal_body(manifest: &routes::UnsealManifest, reseal: bool) -> routes::UnsealCommitRequest {
    routes::UnsealCommitRequest {
        reseal,
        items: manifest.items.iter().map(unseal_entry).collect(),
    }
}

/// `refusal` names `claim` and says nothing of who owns it now.
fn assert_names_only_the_claim(refusal: &str, claim: Uuid, other_group: Uuid) {
    assert!(refusal.contains(&claim.to_string()), "{refusal}");
    assert!(!refusal.contains(&other_group.to_string()), "{refusal}");
}

/// Two sealed claims of one applied plan.
async fn two_sealed(pool: &PgPool, world: &fx::World) -> (Uuid, Uuid, Uuid) {
    make_keyed(pool, world.target_group).await;
    let kept = seed_subject(pool, world, "a subject the plan group keeps").await;
    let moved = seed_subject(pool, world, "a subject that changes hands").await;
    let plan = applied_seal_plan(pool, world, &[kept, moved]).await;
    seal_through_routes(pool, world, plan, 2).await;
    (plan, kept, moved)
}

/// A claim that changed owner after it was sealed is not opened by a re-seal,
/// nor is any other claim on its page. The plain unseal still opens it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reseal_opens_no_claim_the_target_group_no_longer_owns(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let (plan, kept, moved) = two_sealed(&pool, &world).await;
    let before = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(before.seal_refusal, None, "CALIBRATION");

    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "reseal-other").await;
    re_own(
        &mut pool.acquire().await.expect("acquire"),
        &[moved],
        other_group,
    )
    .await;

    let after = fetch_unseal_manifest(&pool, &world, plan).await;
    let reason = after.seal_refusal.as_deref().expect("a refusal");
    assert_names_only_the_claim(reason, moved, other_group);
    assert!(!reason.contains(&kept.to_string()), "{reason}");

    let err = post_unseal_commit(&pool, &world, plan, unseal_body(&after, true))
        .await
        .map(|r| r.committed)
        .expect_err("a re-seal that could not finish");
    let ApiError::Conflict { reason } = &err else {
        panic!("expected a 409, got {err:?}");
    };
    assert_names_only_the_claim(reason, moved, other_group);
    assert_eq!(
        sealed_rows(&pool, &[kept, moved]).await,
        2,
        "nothing opened"
    );

    // The way back stays open, for the claim that moved too.
    let opened = post_unseal_commit(&pool, &world, plan, unseal_body(&after, false))
        .await
        .expect("a plain unseal");
    assert_eq!(opened.committed, 2);
}

/// The owner is read again under the claim's lock, so a change that commits
/// after the manifest was served is still seen.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_change_in_flight_at_the_reseals_unseal_refuses_it(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let (plan, kept, moved) = two_sealed(&pool, &world).await;
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "reseal-other").await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(manifest.seal_refusal, None, "CALIBRATION");

    let mut change = pool.begin().await.expect("begin");
    re_own(&mut change, &[moved], other_group).await;
    let commit = until_it_waits(
        &pool,
        post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true)),
    )
    .await;
    change
        .commit()
        .await
        .expect("the owner change commits first");
    let err = in_time("the commit, once the other writer was done", commit)
        .await
        .map(|r| r.committed)
        .expect_err("the claim has another owner now");
    let ApiError::Conflict { reason } = &err else {
        panic!("expected a 409, got {err:?}");
    };
    assert_names_only_the_claim(reason, moved, other_group);
    assert_eq!(
        sealed_rows(&pool, &[kept, moved]).await,
        2,
        "nothing opened"
    );
}

/// A claim whose ciphertext belongs to another group's key is refused the same
/// way as one another group owns.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reseal_opens_no_claim_sealed_under_another_groups_key(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let (plan, kept, moved) = two_sealed(&pool, &world).await;
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "reseal-other").await;
    make_keyed(&pool, other_group).await;
    sqlx::query("UPDATE claim_encryption SET group_id = $2 WHERE claim_id = $1")
        .bind(moved)
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("bind the ciphertext to the other group");
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    let reason = manifest.seal_refusal.as_deref().expect("a refusal");
    assert_names_only_the_claim(reason, moved, other_group);
    let err = post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true))
        .await
        .map(|r| r.committed)
        .expect_err("a re-seal that could not finish");
    assert!(matches!(&err, ApiError::Conflict { .. }), "got {err:?}");
    assert_eq!(
        sealed_rows(&pool, &[kept, moved]).await,
        2,
        "nothing opened"
    );
}

/// Bind `claim`'s ciphertext to `group`'s key.
async fn bind_ciphertext_to(pool: &PgPool, claim: Uuid, group: Uuid) {
    let bound = sqlx::query("UPDATE claim_encryption SET group_id = $2 WHERE claim_id = $1")
        .bind(claim)
        .bind(group)
        .execute(pool)
        .await
        .expect("bind the ciphertext");
    assert_eq!(bound.rows_affected(), 1, "PREMISE: the claim is sealed");
}

/// What a refused commit must leave alone: every claim's text, which group holds
/// each ciphertext, and how many jobs and audit rows there are.
async fn ceremony_state(pool: &PgPool) -> (Vec<(Uuid, String, Option<Uuid>)>, i64, i64) {
    let claims = sqlx::query_as(
        "SELECT c.id, c.content, ce.group_id FROM claims c \
           LEFT JOIN claim_encryption ce ON ce.claim_id = c.id ORDER BY c.id",
    )
    .fetch_all(pool)
    .await
    .expect("read the claims");
    let (jobs, audit) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM privatization_audit)",
    )
    .fetch_one(pool)
    .await
    .expect("count the jobs and audit rows");
    (claims, jobs, audit)
}

/// The commit is a `409` that names `foreign`, not `other_group`, not `kept`.
fn assert_not_the_groups_seal(err: &ApiError, foreign: Uuid, kept: Uuid, other_group: Uuid) {
    let ApiError::Conflict { reason } = err else {
        panic!("expected a 409, got {err:?}");
    };
    assert_names_only_the_claim(reason, foreign, other_group);
    assert!(!reason.contains(&kept.to_string()), "{reason}");
}

/// An unseal-commit counts a claim as already done only when it has no
/// ciphertext. One sealed under another group's key refuses the whole request,
/// alone or beside a claim this group can open, and nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_commit_counts_only_claims_with_no_ciphertext_as_done(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let (plan, kept, foreign) = two_sealed(&pool, &world).await;
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "unseal-other").await;
    make_keyed(&pool, other_group).await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    let body = |claims: &[Uuid]| {
        let mut body = unseal_body(&manifest, false);
        body.items.retain(|i| claims.contains(&i.claim_id));
        assert_eq!(body.items.len(), claims.len());
        body
    };
    bind_ciphertext_to(&pool, foreign, other_group).await;

    let before = ceremony_state(&pool).await;
    for batch in [vec![foreign], vec![kept, foreign]] {
        let err = post_unseal_commit(&pool, &world, plan, body(&batch))
            .await
            .map(|r| (r.committed, r.already_done))
            .expect_err("a claim sealed under another group's key is not done");
        assert_not_the_groups_seal(&err, foreign, kept, other_group);
        assert_eq!(ceremony_state(&pool).await, before, "something was written");
    }

    // The other case: the same claim opened twice is done the second time.
    for want in [(1, 0), (0, 1)] {
        let resp = post_unseal_commit(&pool, &world, plan, body(&[kept]))
            .await
            .expect("this group's own claim");
        assert_eq!((resp.committed, resp.already_done), want);
    }
    // An open claim beside a foreign one is refused too.
    post_unseal_commit(&pool, &world, plan, body(&[kept, foreign]))
        .await
        .map(|r| (r.committed, r.already_done))
        .expect_err("still not done");
    bind_ciphertext_to(&pool, foreign, world.target_group).await;
    let resp = post_unseal_commit(&pool, &world, plan, body(&[kept, foreign]))
        .await
        .expect("one open, one to open");
    assert_eq!((resp.committed, resp.already_done), (1, 1));
}

/// A seal-commit does not count a claim sealed under another group's key as
/// already done either, although the target group owns the claim: the request is
/// refused and nothing in it is sealed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_commit_does_not_count_another_groups_seal_as_done(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "seal-other").await;
    make_keyed(&pool, other_group).await;
    for beside_an_open_claim in [false, true] {
        let foreign = seed_subject(&pool, &world, "sealed elsewhere").await;
        let kept = seed_subject(&pool, &world, "still to be sealed").await;
        let claims = if beside_an_open_claim {
            vec![foreign, kept]
        } else {
            vec![foreign]
        };
        let plan = applied_seal_plan(&pool, &world, &claims).await;
        seal_through_routes(&pool, &world, plan, claims.len()).await;
        if beside_an_open_claim {
            let mut open = unseal_body(&fetch_unseal_manifest(&pool, &world, plan).await, false);
            open.items.retain(|i| i.claim_id == kept);
            post_unseal_commit(&pool, &world, plan, open)
                .await
                .expect("open one of the two");
        }
        bind_ciphertext_to(&pool, foreign, other_group).await;

        let manifest = fetch_seal_manifest(&pool, &world, plan)
            .await
            .expect("seal manifest");
        assert_eq!(manifest.items.len(), claims.len(), "PREMISE");
        let before = ceremony_state(&pool).await;
        let err = post_seal_commit(&pool, &world, plan, seal_body(&manifest).await)
            .await
            .map(|r| (r.committed, r.already_done))
            .expect_err("a claim sealed under another group's key is not done");
        assert_not_the_groups_seal(&err, foreign, kept, other_group);
        assert_eq!(ceremony_state(&pool).await, before, "something was written");

        // What the answer says to do: a new plan without the claim.
        if beside_an_open_claim {
            let without = applied_seal_plan(&pool, &world, &[kept]).await;
            seal_through_routes(&pool, &world, without, 1).await;
            unseal_through_routes(&pool, &world, without, 1).await;
        }
    }
}

/// The other way out of that refusal: the group whose key holds the claim unseals it
/// with its own plan, although it no longer owns it, and the owning group's plan then
/// seals it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_its_former_group_unseals_can_be_sealed_by_its_new_one(pool: PgPool) {
    let former = fx::World::seed(&pool).await;
    let (old_plan, kept, moved) = two_sealed(&pool, &former).await;
    let owner = fx::World::seed(&pool).await;
    make_keyed(&pool, owner.target_group).await;
    // The claim's author moves with it: a plan that costs an author their claim needs
    // a second approver, which is not what this test is about.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         SELECT $1, c.agent_id, ''::bytea, 0, 'writer' FROM claims c WHERE c.id = $2",
    )
    .bind(owner.target_group)
    .bind(moved)
    .execute(&pool)
    .await
    .expect("the author joins the owning group");
    re_own(
        &mut pool.acquire().await.expect("acquire"),
        &[moved],
        owner.target_group,
    )
    .await;
    let plan = applied_seal_plan(&pool, &owner, &[moved]).await;
    let manifest = fetch_seal_manifest(&pool, &owner, plan)
        .await
        .expect("seal manifest");
    let err = post_seal_commit(&pool, &owner, plan, seal_body(&manifest).await)
        .await
        .map(|r| (r.committed, r.already_done))
        .expect_err("still sealed under the former group's key");
    assert_not_the_groups_seal(&err, moved, kept, former.target_group);

    unseal_through_routes(&pool, &former, old_plan, 2).await;
    seal_through_routes(&pool, &owner, plan, 1).await;
    let holder: Uuid =
        sqlx::query_scalar("SELECT group_id FROM claim_encryption WHERE claim_id = $1")
            .bind(moved)
            .fetch_one(&pool)
            .await
            .expect("sealed again");
    assert_eq!(holder, owner.target_group);
}

/// Both commits look for another group's ciphertext after they hold the claims'
/// locks: one that is being written when the commit arrives is waited for, and
/// refuses it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commit_sees_another_groups_seal_that_lands_while_it_waits(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "seals-meanwhile").await;
    make_keyed(&pool, other_group).await;
    for unseal in [false, true] {
        let claim = seed_subject(&pool, &world, &format!("contended, unseal: {unseal}")).await;
        let plan = applied_seal_plan(&pool, &world, &[claim]).await;
        let to_seal = fetch_seal_manifest(&pool, &world, plan)
            .await
            .expect("seal manifest");
        if unseal {
            seal_through_routes(&pool, &world, plan, 1).await;
        }
        let to_open = fetch_unseal_manifest(&pool, &world, plan).await;

        let mut other = pool.begin().await.expect("begin");
        for statement in [
            "DELETE FROM claim_encryption WHERE claim_id = $1 AND group_id <> $2",
            "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                           encrypted_content) \
             VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
        ] {
            sqlx::query(statement)
                .bind(claim)
                .bind(other_group)
                .execute(&mut *other)
                .await
                .expect("another group's seal, uncommitted");
        }
        let answer = if unseal {
            let commit = post_unseal_commit(&pool, &world, plan, unseal_body(&to_open, false));
            let commit = until_it_waits(&pool, commit).await;
            other.commit().await.expect("the other seal commits first");
            in_time("the commit, once the other writer was done", commit).await
        } else {
            let commit = post_seal_commit(&pool, &world, plan, seal_body(&to_seal).await);
            let commit = until_it_waits(&pool, commit).await;
            other.commit().await.expect("the other seal commits first");
            in_time("the commit, once the other writer was done", commit).await
        };
        let err = answer
            .map(|r| (r.committed, r.already_done))
            .expect_err("sealed under another group's key by now");
        assert_not_the_groups_seal(&err, claim, Uuid::nil(), other_group);
    }
}

/// A request that does not say whether it is half of a re-seal does not parse.
#[test]
fn an_unseal_commit_says_whether_it_will_seal_again() {
    let parse = serde_json::from_value::<routes::UnsealCommitRequest>;
    let err = parse(serde_json::json!({"items": []})).expect_err("unsaid");
    assert!(err.to_string().contains("reseal"), "{err}");
    assert!(
        parse(serde_json::json!({"reseal": true, "items": []}))
            .expect("said")
            .reseal
    );
}

/// Run the group's re-seal check and report whether its flag is still set.
async fn flag_after_check(pool: &PgPool, world: &fx::World) -> bool {
    let handler =
        epigraph_jobs::privatization::PrivatizationResealHandler::new(fx::scoped(pool).await);
    let job = epigraph_jobs::EpiGraphJob::PrivatizationReseal {
        group_id: world.target_group,
        dispatched_by: world.actor,
        correlation_id: "t".to_string(),
    }
    .into_job()
    .expect("a job");
    epigraph_jobs::JobHandler::handle(&handler, &job)
        .await
        .expect("the check runs");
    sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
        .bind(world.target_group)
        .fetch_one(pool)
        .await
        .expect("read the flag")
}

/// A claim a re-seal opened and did not seal keeps the group's flag set, and the
/// manifest names it. Sealing it, or having opened it for good, clears the flag.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_a_reseal_left_open_keeps_the_groups_flag(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "opened, and not sealed yet").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    let flag = || async {
        sqlx::query("UPDATE groups SET reseal_required_at = now() WHERE id = $1")
            .bind(world.target_group)
            .execute(&pool)
            .await
            .expect("flag the group");
    };

    flag().await;
    rotate_to(
        &mut pool.acquire().await.expect("acquire"),
        world.target_group,
        1,
    )
    .await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, true))
        .await
        .expect("the re-seal's first half");
    assert!(
        flag_after_check(&pool, &world).await,
        "the re-seal is not finished while a claim it opened is in plaintext"
    );

    seal_through_routes(&pool, &world, plan, 1).await;
    assert!(!flag_after_check(&pool, &world).await, "sealed again");

    // A plain unseal is an answer to a rotation too.
    flag().await;
    unseal_through_routes(&pool, &world, plan, 1).await;
    assert!(!flag_after_check(&pool, &world).await, "opened for good");
}

/// How many re-seal checks are queued for the plan's group.
async fn queued_checks(pool: &PgPool, world: &fx::World) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE job_type = 'privatization_reseal' \
            AND payload->'PrivatizationReseal'->>'group_id' = $1",
    )
    .bind(world.target_group.to_string())
    .fetch_one(pool)
    .await
    .expect("count the checks")
}

async fn set_flag(pool: &PgPool, group: Uuid) {
    sqlx::query("UPDATE groups SET reseal_required_at = now() WHERE id = $1")
        .bind(group)
        .execute(pool)
        .await
        .expect("flag the group");
}

/// Open every claim `plan` holds sealed, as the first half of a re-seal.
async fn open_for_reseal(pool: &PgPool, world: &fx::World, plan: Uuid) {
    let manifest = fetch_unseal_manifest(pool, world, plan).await;
    assert!(!manifest.items.is_empty(), "PREMISE: something is sealed");
    post_unseal_commit(pool, world, plan, unseal_body(&manifest, true))
        .await
        .expect("the re-seal's first half");
}

/// A claim a re-seal left open counts for the group that owns it. When it moves
/// to another group it stops holding the first group's flag, and the next read of
/// the unseal manifest queues the check that clears it. The new owner is not
/// flagged: nothing of its own is sealed under a retired key. Back with the first
/// group, the claim is that group's to seal again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_left_open_stops_holding_the_flag_when_it_changes_owner(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "opened, then moved").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    let base = queued_checks(&pool, &world).await;
    fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(queued_checks(&pool, &world).await, base, "no flag to clear");

    let mut conn = pool.acquire().await.expect("acquire");
    set_flag(&pool, world.target_group).await;
    rotate_to(&mut conn, world.target_group, 1).await;
    fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(
        queued_checks(&pool, &world).await,
        base,
        "a ciphertext of the retired epoch is left"
    );
    open_for_reseal(&pool, &world, plan).await;
    let base = queued_checks(&pool, &world).await;
    assert_eq!(
        fetch_unseal_manifest(&pool, &world, plan).await.left_open,
        [claim]
    );
    assert_eq!(queued_checks(&pool, &world).await, base, "a claim is open");
    assert!(flag_after_check(&pool, &world).await, "CALIBRATION");

    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "open-other").await;
    re_own(&mut conn, &[claim], other_group).await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert!(manifest.left_open.is_empty(), "{:?}", manifest.left_open);
    assert_eq!(
        queued_checks(&pool, &world).await,
        base + 1,
        "nothing is left to do, so the check that clears the flag is queued"
    );
    assert!(!flag_after_check(&pool, &world).await, "and clears it");
    let theirs: bool =
        sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
            .bind(other_group)
            .fetch_one(&pool)
            .await
            .expect("read the new owner's flag");
    assert!(!theirs, "the new owner has nothing to re-seal");
    fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(queued_checks(&pool, &world).await, base + 1);

    re_own(&mut conn, &[claim], world.target_group).await;
    assert_eq!(
        fetch_unseal_manifest(&pool, &world, plan).await.left_open,
        [claim],
        "the group owns it again, and it is still open"
    );
}

/// A plan's manifest names the claims that plan opened, not those another plan of
/// the same group did.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_answers_for_the_claims_it_opened_itself(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let mut plans = Vec::new();
    for text in ["opened by one plan", "opened by another"] {
        let claim = seed_subject(&pool, &world, text).await;
        let plan = applied_seal_plan(&pool, &world, &[claim]).await;
        seal_through_routes(&pool, &world, plan, 1).await;
        open_for_reseal(&pool, &world, plan).await;
        plans.push((plan, claim));
    }
    for (plan, claim) in plans {
        assert_eq!(
            fetch_unseal_manifest(&pool, &world, plan).await.left_open,
            [claim]
        );
    }
}

/// A reverted plan has given its claims back, so one it had opened is unfinished
/// work no longer, although the group still owns it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reverted_plan_leaves_nothing_open(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "opened, then reverted").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    // What the revert restores is a public claim of the same group.
    sqlx::query(
        "UPDATE privatization_plan_items SET before_owner_group_id = $2 WHERE plan_id = $1",
    )
    .bind(plan)
    .bind(world.target_group)
    .execute(&pool)
    .await
    .expect("the pre-image");
    seal_through_routes(&pool, &world, plan, 1).await;
    open_for_reseal(&pool, &world, plan).await;
    set_flag(&pool, world.target_group).await;
    assert!(flag_after_check(&pool, &world).await, "CALIBRATION");

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(
        &fx::scoped(&pool).await,
        &fx::revert_job(plan, world.actor, &correlation),
        50,
    )
    .await
    .expect("revert");
    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    assert_eq!(
        fx::tenancy(&pool, claim).await.1,
        world.target_group,
        "PREMISE: the owner does not decide this one"
    );
    assert!(!flag_after_check(&pool, &world).await);
}

/// A claim that carries ciphertext again is not open, whoever wrote it. And a
/// ciphertext no seal ceremony wrote is not offered for a client to try its key
/// on: it need not be bound to the group's key.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ciphertext_from_outside_the_ceremony_is_neither_open_nor_a_key_check(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let opened = seed_subject(&pool, &world, "opened, then encrypted elsewhere").await;
    let plan = applied_seal_plan(&pool, &world, &[opened]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    open_for_reseal(&pool, &world, plan).await;
    set_flag(&pool, world.target_group).await;
    assert!(flag_after_check(&pool, &world).await, "CALIBRATION");
    fx::encrypt_claim(&pool, opened, world.target_group).await;
    let manifest = fetch_unseal_manifest_page(&pool, &world, plan, None, Some(1)).await;
    assert!(manifest.left_open.is_empty(), "{:?}", manifest.left_open);
    assert!(!flag_after_check(&pool, &world).await);

    let never = seed_subject(&pool, &world, "encrypted elsewhere, never sealed").await;
    let plan = applied_seal_plan(&pool, &world, &[never]).await;
    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(opened)
        .execute(&pool)
        .await
        .expect("leave one ciphertext in the group");
    fx::encrypt_claim(&pool, never, world.target_group).await;
    let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
    assert_eq!(manifest.items.len(), 1, "PREMISE: at the active epoch");
    assert_eq!(manifest.active_epoch, Some(manifest.items[0].epoch));
    assert!(manifest.key_check.is_none());
}

/// Past its preview's lifetime a plan serves a re-seal only what the group's
/// ceremony sealed before. A claim opened from a ciphertext the ceremony did not
/// write is not among them.
#[sqlx::test(migrations = "../../migrations")]
async fn an_expired_plan_serves_a_reseal_only_what_was_sealed_before(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let sealed = seed_subject(&pool, &world, "sealed by the ceremony").await;
    let never = seed_subject(&pool, &world, "opened from another ciphertext").await;
    let plan = applied_seal_plan(&pool, &world, &[sealed, never]).await;
    for (action, claim) in [
        ("item.seal", sealed),
        (epigraph_db::repos::privatization::RESEAL_OPEN_ACTION, never),
    ] {
        epigraph_db::repos::privatization::PrivatizationRepository::record_seal_audit_conn(
            &mut pool.acquire().await.expect("acquire"),
            plan,
            world.actor,
            action,
            &[claim],
            false,
            None,
        )
        .await
        .expect("record the act");
    }
    let served = || async {
        let query = routes::ManifestQuery {
            cursor: None,
            limit: None,
            reseal_opened_only: true,
        };
        query_seal_manifest(&pool, &world, plan, query)
            .await
            .expect("the seal manifest")
            .items
            .iter()
            .map(|i| i.claim_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(served().await, [never], "CALIBRATION: fresh, it is served");
    expire(&pool, plan).await;
    assert!(served().await.is_empty());
}

// ---------------------------------------------------------------------------
// An unseal restores only over the ciphertext it was decrypted from.
// ---------------------------------------------------------------------------

/// What `claim` and its evidence hold: content, labels, and each evidence body.
async fn text_of(pool: &PgPool, claim: Uuid) -> (String, Vec<String>, Vec<Option<String>>) {
    sqlx::query_as(
        "SELECT c.content, c.labels, \
                ARRAY(SELECT e.raw_content FROM evidence e WHERE e.claim_id = c.id ORDER BY e.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the claim's text")
}

/// The commit is refused as a `409` that names the claim.
fn assert_stale(err: &ApiError, claim: Uuid) {
    let ApiError::Conflict { reason } = err else {
        panic!("expected a 409, got {err:?}");
    };
    assert!(reason.contains("another ciphertext"), "{reason}");
    assert!(reason.contains(&claim.to_string()), "{reason}");
}

/// An unseal-commit made from an earlier ciphertext is refused after the claim was
/// opened, edited and sealed again, whether or not the epoch changed; the newer text
/// is kept. Neither value alone names the ciphertext.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_commit_from_an_earlier_ciphertext_is_refused(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "the first text").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    for epoch in [0, 1] {
        let stale = fetch_unseal_manifest(&pool, &world, plan).await;
        unseal_through_routes(&pool, &world, plan, 1).await;
        let edited = format!("edited before epoch {epoch}");
        sqlx::query("UPDATE claims SET labels = ARRAY[$2] WHERE id = $1")
            .bind(claim)
            .bind(&edited)
            .execute(&pool)
            .await
            .expect("edit the labels");
        sqlx::query("UPDATE evidence SET raw_content = $2 WHERE claim_id = $1")
            .bind(claim)
            .bind(&edited)
            .execute(&pool)
            .await
            .expect("edit the evidence");
        if epoch > 0 {
            let mut conn = pool.acquire().await.expect("acquire");
            rotate_to(&mut conn, world.target_group, epoch).await;
        }
        seal_through_routes(&pool, &world, plan, 1).await;

        for reseal in [true, false] {
            let err = post_unseal_commit(&pool, &world, plan, unseal_body(&stale, reseal))
                .await
                .map(|r| r.committed)
                .expect_err("made from another ciphertext");
            assert_stale(&err, claim);
        }
        let now = fetch_unseal_manifest(&pool, &world, plan).await;
        assert_eq!(now.items[0].epoch, epoch, "PREMISE");
        let mut only_digest = unseal_body(&stale, false);
        only_digest.items[0].epoch = epoch;
        let mut only_epoch = unseal_body(&now, false);
        only_epoch.items[0].epoch = epoch + 1;
        for body in [only_digest, only_epoch] {
            let err = post_unseal_commit(&pool, &world, plan, body)
                .await
                .map(|r| r.committed)
                .expect_err("one of the two does not match");
            assert_stale(&err, claim);
        }
        assert_eq!(sealed_rows(&pool, &[claim]).await, 1, "still sealed");

        unseal_through_routes(&pool, &world, plan, 1).await;
        let (_, labels, bodies) = text_of(&pool, claim).await;
        assert_eq!(
            labels,
            std::slice::from_ref(&edited),
            "the newer text is what opens"
        );
        assert_eq!(bodies, [Some(edited)]);
        seal_through_routes(&pool, &world, plan, 1).await;
    }
}

/// The unseal compares the ciphertext and its cover under the claim's lock, so a
/// seal that commits while the unseal waits is seen.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_that_lands_while_an_unseal_waits_is_seen(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "the first text").await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    let stale = fetch_unseal_manifest(&pool, &world, plan).await;
    unseal_through_routes(&pool, &world, plan, 1).await;
    let added = seed_body(&pool, claim, "added while the claim was open").await;
    let manifest = fetch_seal_manifest(&pool, &world, plan)
        .await
        .expect("seal manifest");

    // The seal holds the claim's lock and waits here for the evidence row.
    let mut blocker = pool.begin().await.expect("begin");
    sqlx::query("SELECT id FROM evidence WHERE id = $1 FOR UPDATE")
        .bind(added)
        .execute(&mut *blocker)
        .await
        .expect("hold the evidence row");
    let seal = until_it_waits(
        &pool,
        post_seal_commit(&pool, &world, plan, seal_body(&manifest).await),
    )
    .await;
    // The unseal does what it does before the lock, and then waits for it.
    let mut unseal = Box::pin(post_unseal_commit(
        &pool,
        &world,
        plan,
        unseal_body(&stale, false),
    ));
    let early = tokio::time::timeout(std::time::Duration::from_millis(1500), &mut unseal).await;
    assert!(early.is_err(), "PREMISE: the unseal waits for the seal");
    drop(blocker);
    let (sealed, unsealed) = in_time("the seal and the unseal", async {
        tokio::join!(seal, unseal)
    })
    .await;
    assert_eq!(sealed.expect("the seal").committed, 1);
    let err = unsealed
        .map(|r| r.committed)
        .expect_err("the claim was sealed again in between");
    assert_stale(&err, claim);

    // Everything is under the seal, and all of it comes back.
    assert_eq!(sealed_rows(&pool, &[claim]).await, 1);
    unseal_through_routes(&pool, &world, plan, 1).await;
    let body: Option<String> = sqlx::query_scalar("SELECT raw_content FROM evidence WHERE id = $1")
        .bind(added)
        .fetch_one(&pool)
        .await
        .expect("read the added evidence");
    assert_eq!(body.as_deref(), Some("added while the claim was open"));
}

/// A claim opened to be sealed again is not queued for the embedding provider, nor
/// is its figure; the same claim opened for good is, with its figure.
#[sqlx::test(migrations = "../../migrations")]
async fn only_an_unseal_for_good_queues_an_embedding(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let claim = seed_subject(&pool, &world, "not for the provider yet").await;
    seed_figure(&pool, claim, Some("nor is its caption")).await;
    let plan = applied_seal_plan(&pool, &world, &[claim]).await;
    for (reseal, want) in [(true, 0), (false, 1)] {
        seal_through_routes(&pool, &world, plan, 1).await;
        let manifest = fetch_unseal_manifest(&pool, &world, plan).await;
        let resp = post_unseal_commit(&pool, &world, plan, unseal_body(&manifest, reseal))
            .await
            .expect("open");
        assert_eq!(resp.committed, 1);
        let queued: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE job_type = 'embedding_generation' \
                AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
        )
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count the queued embeddings");
        assert_eq!(queued, want, "reseal: {reseal}");
        let evidence_queued: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs j \
               JOIN evidence e ON e.id::text = \
                    j.payload #>> '{EvidenceEmbeddingGeneration,evidence_id}' \
              WHERE j.job_type = 'evidence_embedding_generation' \
                AND j.max_retries = $2 AND e.claim_id = $1",
        )
        .bind(claim)
        .bind(epigraph_db::repos::privatization::EMBEDDING_RESTORE_JOB_ATTEMPTS)
        .fetch_one(&pool)
        .await
        .expect("count the queued evidence embeddings");
        assert_eq!(evidence_queued, want, "evidence, reseal: {reseal}");
    }
}

/// Run the nightly graph clustering over the whole database.
async fn cluster_nightly(pool: &PgPool) -> Uuid {
    use epigraph_jobs::cluster_graph::runner::{run_clustering, RunConfig};
    let cfg = RunConfig {
        resolution: 1.0,
        retain_runs: 3,
    };
    run_clustering(pool, &cfg)
        .await
        .expect("run_clustering")
        .run_id
}

/// `(member, label)` of every neighbourhood membership of `run`.
async fn hoods(pool: &PgPool, run: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as(
        "SELECT m.claim_id, h.label FROM claim_neighborhood_membership m \
           JOIN graph_neighborhoods h ON h.id = m.neighborhood_id WHERE h.run_id = $1",
    )
    .bind(run)
    .fetch_all(pool)
    .await
    .expect("read the neighbourhoods")
}

/// A theme holding `claims`.
async fn theme_with(pool: &PgPool, claims: &[Uuid]) -> Uuid {
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label) VALUES ('seal map theme') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed the theme");
    put_in_theme(pool, claims, theme).await;
    theme
}

async fn put_in_theme(pool: &PgPool, claims: &[Uuid], theme: Uuid) {
    sqlx::query("UPDATE claims SET theme_id = $2 WHERE id = ANY($1)")
        .bind(claims)
        .bind(theme)
        .execute(pool)
        .await
        .expect("theme the claims");
}

/// The nightly pass gives a sealed claim no neighbourhood, also when something
/// put it back in a theme, and does not count it in the stored size. The
/// readable claim beside it keeps its place.
///
/// Verified to fail: without the `claim_encryption` filter in
/// `cluster_graph::neighborhood::run_one_theme` the sealed claim is a member.
#[sqlx::test(migrations = "../../migrations")]
async fn the_nightly_gives_a_sealed_claim_no_neighbourhood(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let sealed = seed_subject(&pool, &world, "leaves the neighbourhood").await;
    let kept = viewer_fixture::seed_public_claim(&pool, world.actor, "stays in it").await;
    let theme = theme_with(&pool, &[sealed, kept]).await;
    let before = hoods(&pool, cluster_nightly(&pool).await).await;
    assert_eq!(before.len(), 2, "CALIBRATION: both are members: {before:?}");

    let plan = applied_seal_plan(&pool, &world, &[sealed]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    put_in_theme(&pool, &[sealed], theme).await;

    let run = cluster_nightly(&pool).await;
    let members: Vec<Uuid> = hoods(&pool, run).await.into_iter().map(|m| m.0).collect();
    assert_eq!(members, [kept]);
    let sizes: Vec<i32> =
        sqlx::query_scalar("SELECT size FROM graph_neighborhoods WHERE run_id = $1")
            .bind(run)
            .fetch_all(&pool)
            .await
            .expect("sizes");
    assert_eq!(sizes, [1]);
}

/// After a seal the graph route's read shows the sealed claim's neighbourhood
/// exactly as it shows one that never had a name: by its position.
///
/// Verified to fail: with a placeholder outside the form the read renumbers
/// (one made of the row's id), the first label differs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seals_neighbourhood_reads_like_one_never_named(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    make_keyed(&pool, world.target_group).await;
    let sealed = seed_subject(&pool, &world, "was in the named one").await;
    let mut kept = Vec::new();
    for text in ["beside it", "beside it too", "in the unnamed one"] {
        kept.push(viewer_fixture::seed_public_claim(&pool, world.actor, text).await);
    }
    let theme = theme_with(&pool, &[sealed, kept[0], kept[1], kept[2]]).await;
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO graph_cluster_runs (run_id, cluster_count) VALUES ($1, 0)")
        .bind(run)
        .execute(&pool)
        .await
        .expect("seed the run");
    for (label, members) in [
        ("A Name From Text", vec![sealed, kept[0], kept[1]]),
        ("neighborhood-7", vec![kept[2]]),
    ] {
        sqlx::query(
            "WITH h AS (INSERT INTO graph_neighborhoods (run_id, theme_id, label, size) \
                        VALUES ($1, $2, $3, 1) RETURNING id) \
             INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             SELECT $1, c, h.id FROM h, unnest($4::uuid[]) c",
        )
        .bind(run)
        .bind(theme)
        .bind(label)
        .bind(&members)
        .execute(&pool)
        .await
        .expect("seed the neighbourhood");
    }
    let shown = || async {
        let viewer = epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
            .await
            .expect("viewer");
        epigraph_db::repos::graph_view::GraphViewRepository::theme_neighborhoods(
            &pool, &viewer, run, theme, 10,
        )
        .await
        .expect("theme_neighborhoods")
        .into_iter()
        .map(|h| h.label)
        .collect::<Vec<_>>()
    };
    assert_eq!(shown().await, ["A Name From Text", "neighborhood-2"]);

    let plan = applied_seal_plan(&pool, &world, &[sealed]).await;
    seal_through_routes(&pool, &world, plan, 1).await;
    assert_eq!(shown().await, ["neighborhood-1", "neighborhood-2"]);
}
