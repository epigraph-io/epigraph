//! `submit_ds_evidence` says what its write did to the caller's BBA slot
//! (backlog bcbe34b2).
//!
//! # What was wrong, measured at origin/main before this file
//!
//! The BBA is upserted on `(claim, frame, agent, perspective)` and the tool
//! returned only the row id. An identical resubmission answered exactly like a
//! first submission (same `mass_function_id`, `bba_count` unchanged) with no
//! signal that nothing new was combined, so a multi-round caller believed N
//! updates applied when one did. Worse, a resubmission with DIFFERENT masses on
//! the same key silently REPLACED the earlier BBA under the same id.
//!
//! Now every response carries `write_outcome` (`inserted` | `unchanged` |
//! `replaced`) and `deduplicated` (true iff `unchanged`), and the two
//! non-insert outcomes add a warning. Assertions read JSON keys, so this file
//! compiles against the pre-fix response type and fails on the assertions.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_crypto::AgentSigner;
use epigraph_mcp::tools::ds_auto::ensure_binary_frame;
use epigraph_mcp::types::SubmitDsEvidenceParams;
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use sqlx::PgPool;
use uuid::Uuid;

async fn make_server(pool: PgPool) -> EpiGraphMcpFull {
    let signer = AgentSigner::from_bytes(&[0x6bu8; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None);
    let scoped = fixture::scoped_pool(&pool).await;
    EpiGraphMcpFull::new(pool, signer, embedder, false).with_scoped_pool(scoped)
}

async fn insert_claim(pool: &PgPool, content: &str) -> Uuid {
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
         VALUES (sha256(gen_random_uuid()::text::bytea), 'dedup-agent', 'system', ARRAY['test'])
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
         VALUES ($1, sha256($1::bytea), 0.5, $2, true) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn submit(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
    frame: Uuid,
    masses: serde_json::Value,
    perspective: Option<&str>,
) -> serde_json::Value {
    let mut v = serde_json::json!({
        "claim_id": claim.to_string(),
        "frame_id": frame.to_string(),
        "hypothesis_index": 0,
        "masses": masses,
    });
    if let Some(p) = perspective {
        v["perspective_id"] = serde_json::json!(p);
    }
    let params: SubmitDsEvidenceParams = serde_json::from_value(v).expect("params");
    first_text(
        &tools::ds::submit_ds_evidence(server, viewer, params, None)
            .await
            .expect("submit_ds_evidence"),
    )
}

fn warnings(out: &serde_json::Value) -> Vec<String> {
    out.get("warnings")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .map(|w| w.as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The claim's cached belief columns, as the recompute wrote them.
async fn cached_belief(pool: &PgPool, claim: Uuid) -> (Option<f64>, Option<f64>, Option<f64>) {
    sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read cached belief")
}

fn assert_same_belief(a: &serde_json::Value, b: &serde_json::Value) {
    for k in ["belief", "plausibility", "pignistic_prob"] {
        let (x, y) = (
            a[k].as_f64().unwrap_or(f64::NAN),
            b[k].as_f64().unwrap_or(f64::NAN),
        );
        assert!(
            (x - y).abs() <= 1e-12,
            "{k} moved on an `unchanged` write: {x} -> {y} ({a} vs {b})"
        );
    }
}

async fn stored_masses(pool: &PgPool, id: &str) -> serde_json::Value {
    sqlx::query_scalar("SELECT masses FROM mass_functions WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read stored masses")
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_write_reports_whether_it_inserted_deduplicated_or_replaced(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(pool.clone()).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.unwrap(), &viewer)
        .await
        .unwrap();
    let claim = insert_claim(&pool, "bcbe34b2: dedup signal").await;
    let masses = serde_json::json!({"0": 0.7, "0,1": 0.3});

    // First submission: a new row.
    let first = submit(&server, &viewer, claim, frame, masses.clone(), None).await;
    assert_eq!(first["write_outcome"], "inserted", "{first}");
    assert_eq!(first["deduplicated"], false, "{first}");
    assert!(
        warnings(&first).is_empty(),
        "a first submission carries no warning: {first}"
    );
    let id = first["mass_function_id"].as_str().expect("id").to_string();
    let cache_after_first = cached_belief(&pool, claim).await;
    assert!(
        cache_after_first.0.is_some(),
        "CALIBRATION: the first submission wrote the claim's cached belief"
    );

    // (a) Byte-identical resubmission: folded once, and SAID so.
    let again = submit(&server, &viewer, claim, frame, masses.clone(), None).await;
    assert_eq!(again["mass_function_id"], id.as_str(), "{again}");
    assert_eq!(again["bba_count"], 1, "{again}");
    assert_eq!(again["write_outcome"], "unchanged", "{again}");
    assert_eq!(again["deduplicated"], true, "{again}");
    let w = warnings(&again);
    assert_eq!(w.len(), 1, "{again}");
    assert!(
        w[0].contains("identical") && w[0].contains("not combined again"),
        "the dedup warning must say the resubmission was not combined again: {w:?}"
    );
    // ... and what it says holds: the belief did not move on its account,
    // neither in the response nor in the claim's cache.
    assert_same_belief(&first, &again);
    assert_eq!(
        cached_belief(&pool, claim).await,
        cache_after_first,
        "an `unchanged` write must leave the claim's cached belief as it was"
    );

    // (b) Different masses on the same (claim, frame, agent, perspective) key:
    // the earlier BBA is REPLACED in place, and that is said too.
    let changed = serde_json::json!({"0": 0.4, "1": 0.2, "0,1": 0.4});
    let replaced = submit(&server, &viewer, claim, frame, changed.clone(), None).await;
    assert_eq!(replaced["mass_function_id"], id.as_str(), "{replaced}");
    assert_eq!(replaced["bba_count"], 1, "{replaced}");
    assert_eq!(replaced["write_outcome"], "replaced", "{replaced}");
    assert_eq!(replaced["deduplicated"], false, "{replaced}");
    let w = warnings(&replaced);
    assert_eq!(w.len(), 1, "{replaced}");
    assert!(
        w[0].contains("REPLACED") && w[0].contains("perspective_id"),
        "the replace warning must name the overwrite and the way to add evidence: {w:?}"
    );
    let stored = stored_masses(&pool, &id).await;
    for (k, want) in changed.as_object().unwrap() {
        let got = stored[k].as_f64().unwrap_or(f64::NAN);
        assert!(
            (got - want.as_f64().unwrap()).abs() < 1e-12,
            "stored {k}: {got} vs {want} ({stored})"
        );
    }

    // (b2) The SAME masses on the same key with a different evidence_type is
    // not a restatement: the upsert overwrites evidence_type, which changes
    // the calibrated weight the combine applies, so it is `replaced`.
    let typed = serde_json::json!({
        "claim_id": claim.to_string(),
        "frame_id": frame.to_string(),
        "hypothesis_index": 0,
        "masses": changed.clone(),
        "evidence_type": "empirical",
    });
    let retyped = first_text(
        &tools::ds::submit_ds_evidence(
            &server,
            &viewer,
            serde_json::from_value(typed).expect("params"),
            None,
        )
        .await
        .expect("submit_ds_evidence (typed)"),
    );
    assert_eq!(retyped["mass_function_id"], id.as_str(), "{retyped}");
    assert_eq!(retyped["write_outcome"], "replaced", "{retyped}");
    assert_eq!(retyped["deduplicated"], false, "{retyped}");
    let stored_type: Option<String> =
        sqlx::query_scalar("SELECT evidence_type FROM mass_functions WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("read stored evidence_type");
    assert_eq!(
        stored_type.as_deref(),
        Some("empirical"),
        "the retyped BBA replaced the untyped one in place"
    );

    // (c) A distinct perspective adds an independent BBA.
    let created = first_text(
        &tools::perspectives::create_perspective(
            &server,
            &viewer,
            serde_json::from_value(serde_json::json!({"name": "bcbe34b2 lens"})).unwrap(),
            None,
        )
        .await
        .expect("create perspective"),
    );
    let pid = created["perspective_id"].as_str().unwrap().to_string();
    let other = submit(&server, &viewer, claim, frame, masses, Some(&pid)).await;
    assert_ne!(other["mass_function_id"], id.as_str(), "{other}");
    assert_eq!(other["bba_count"], 2, "{other}");
    assert_eq!(other["write_outcome"], "inserted", "{other}");
    assert_eq!(other["deduplicated"], false, "{other}");
}

async fn listed(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
    frame: Uuid,
) -> Vec<serde_json::Value> {
    let params =
        serde_json::from_value(serde_json::json!({ "claim_id": claim, "frame_id": frame }))
            .expect("params");
    let page = first_text(
        &tools::ds::list_claim_bbas(server, viewer, params)
            .await
            .expect("list_claim_bbas"),
    );
    page["items"].as_array().expect("items").clone()
}

/// Backlog 5d0f3d49: an agent that lists a claim's BBAs before it submits can
/// pick a perspective none of them holds, so its submission is `inserted` and
/// the earlier BBA stays as it was. If it reuses the key anyway, the answer
/// carries the overwritten BBA exactly as the listing showed it, and
/// submitting that again restores it.
#[sqlx::test(migrations = "../../migrations")]
async fn listing_the_bbas_first_avoids_a_replacement_and_a_replaced_bba_is_returned(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(pool.clone()).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.unwrap(), &viewer)
        .await
        .unwrap();
    let claim = insert_claim(&pool, "5d0f3d49: list before submitting").await;
    let mut lenses = Vec::new();
    for name in ["5d0f3d49 first lens", "5d0f3d49 second lens"] {
        let created = first_text(
            &tools::perspectives::create_perspective(
                &server,
                &viewer,
                serde_json::from_value(serde_json::json!({ "name": name })).unwrap(),
                None,
            )
            .await
            .expect("create perspective"),
        );
        lenses.push(created["perspective_id"].as_str().unwrap().to_string());
    }
    let first_masses = serde_json::json!({"0": 0.7, "1": 0.1, "0,1": 0.2});
    let first = submit(
        &server,
        &viewer,
        claim,
        frame,
        first_masses,
        Some(&lenses[0]),
    )
    .await;
    assert!(first.get("replaced_bba").is_none(), "{first}");

    let before = listed(&server, &viewer, claim, frame).await;
    assert_eq!(before.len(), 1, "{before:?}");
    assert_eq!(before[0]["mass_function_id"], first["mass_function_id"]);
    let free = lenses
        .iter()
        .find(|l| before.iter().all(|b| b["perspective_id"] != l.as_str()))
        .expect("a perspective no listed BBA uses");
    let masses = serde_json::json!({"0": 0.4, "0,1": 0.6});
    let second = submit(&server, &viewer, claim, frame, masses.clone(), Some(free)).await;
    assert_eq!(second["write_outcome"], "inserted", "{second}");
    let after = listed(&server, &viewer, claim, frame).await;
    assert_eq!(after.len(), 2, "{after:?}");
    assert_eq!(after[0], before[0], "the earlier BBA is as it was");

    let replaced = submit(&server, &viewer, claim, frame, masses, Some(&lenses[0])).await;
    assert_eq!(replaced["write_outcome"], "replaced", "{replaced}");
    let prior = &replaced["replaced_bba"];
    assert_eq!(prior, &before[0], "the BBA as it was listed");

    let restored = submit(
        &server,
        &viewer,
        claim,
        frame,
        prior["masses"].clone(),
        prior["perspective_id"].as_str(),
    )
    .await;
    assert_eq!(restored["write_outcome"], "replaced", "{restored}");
    let row = listed(&server, &viewer, claim, frame)
        .await
        .into_iter()
        .find(|b| b["mass_function_id"] == first["mass_function_id"])
        .expect("the restored BBA");
    for key in [
        "perspective_id",
        "masses",
        "combination_method",
        "evidence_type",
        "source_strength",
        "locality_tag",
    ] {
        assert_eq!(row[key], before[0][key], "{key} is restored");
    }
}

/// The overwritten BBA is read data: a caller whose token carries the write
/// scope but not `claims:read` is told `replaced` without it, and so is one
/// that cannot read a source of that BBA. An `unchanged` answer has none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replaced_answer_needs_the_read_scope_to_carry_the_prior_bba(pool: PgPool) {
    let server = make_server(pool.clone()).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "5d0f3d49-writer").await;
    let claim = fixture::seed_public_claim(&pool, agent, "5d0f3d49: scoped answer").await;
    let auth = |scopes: &[&str]| epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let reader = auth(&["claims:read", "evidence:write"]);
    let writer = auth(&["evidence:write"]);
    let viewer = tools::viewer::request_viewer(&server, Some(&reader))
        .await
        .expect("viewer");
    let frame = ensure_binary_frame(&mut pool.acquire().await.unwrap(), &viewer)
        .await
        .unwrap();
    let (_, other_group) = fixture::seed_agent_with_group(&pool, "5d0f3d49-other").await;
    let hidden = fixture::seed_evidence(&pool, claim, "document").await;
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(hidden)
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("narrow the evidence");
    for (m, who, cites_hidden, outcome, shown) in [
        (0.7, &reader, false, "inserted", false),
        (0.7, &reader, false, "unchanged", false),
        (0.6, &reader, false, "replaced", true),
        (0.5, &writer, false, "replaced", false),
        (0.4, &reader, true, "replaced", false),
    ] {
        if cites_hidden {
            let cited =
                sqlx::query("UPDATE mass_functions SET evidence_id = $2 WHERE claim_id = $1")
                    .bind(claim)
                    .bind(hidden)
                    .execute(&pool)
                    .await
                    .expect("cite it");
            assert_eq!(cited.rows_affected(), 1);
        }
        let params = serde_json::from_value(serde_json::json!({
            "claim_id": claim, "frame_id": frame, "hypothesis_index": 0,
            "masses": {"0": m, "0,1": 1.0 - m},
        }))
        .expect("params");
        let out = first_text(
            &tools::ds::submit_ds_evidence(&server, &viewer, params, Some(who))
                .await
                .expect("submit_ds_evidence"),
        );
        assert_eq!(out["write_outcome"], outcome, "{out}");
        assert_eq!(out.get("replaced_bba").is_some(), shown, "{out}");
    }
}

/// The contract an agent reads names the new fields, so a caller knows to
/// look for them: the served description in short, its reference section in
/// full.
#[test]
fn submit_ds_evidence_description_names_the_write_outcome() {
    let d = epigraph_mcp::server::EpiGraphMcpFull::static_tools()
        .iter()
        .find(|t| t.name == "submit_ds_evidence")
        .and_then(|t| t.description.as_deref().map(str::to_string))
        .expect("submit_ds_evidence is in the manifest and has a description");
    for needle in [
        "write_outcome is inserted, unchanged (deduplicated=true",
        "replaced_bba is then the overwritten BBA",
        "list_claim_bbas",
        "Details: docs/architecture/mcp-tool-reference.md#submit_ds_evidence",
    ] {
        assert!(d.contains(needle), "description lacks {needle:?}: {d}");
    }
    let s = reference_section("submit_ds_evidence");
    for needle in [
        "write_outcome says which happened (inserted, unchanged",
        "deduplicated is true exactly when it is unchanged",
    ] {
        assert!(
            s.contains(needle),
            "the reference section lacks {needle:?}: {s}"
        );
    }
}

/// The `## {tool}` section of `docs/architecture/mcp-tool-reference.md` (up to
/// the next `## ` heading), whitespace collapsed so a re-wrap does not move a
/// needle. Since the description trim of backlog 12244c11 the served
/// description states the rule in short and points here for the long form.
fn reference_section(tool: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/architecture/mcp-tool-reference.md");
    let doc = std::fs::read_to_string(&path).expect("the tool reference doc exists");
    let heading = format!("\n## {tool}\n");
    let start = doc
        .find(&heading)
        .unwrap_or_else(|| panic!("the doc has a `## {tool}` section"));
    let rest = &doc[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}
