//! The read-only cache-owner audit (`cache_owner_audit`, backlog d33a5c9f).
//!
//! One seeded world holds one row per category and the controls next to each:
//!
//! * (1) `repointed_cache`: a claim whose cache records `claim_validity`
//!   while the owner rule elects `binary_truth`, and one whose cache records
//!   no frame; controls: a cache that records its owner, a claim with no cache,
//!   and a re-pointed cache on a claim that is no longer current.
//! * (2) `compound_cached`: a compound holding a cache over a live BBA, and
//!   the d33a5c9f (2) shape, a compound whose only BBA is retracted while its
//!   value stays cached; control: a compound with no cache. Beside it,
//!   `ownerless_cached`: two NON-compounds whose only BBA is retracted, one
//!   still serving the retracted value (the pre-vacate shape) and one
//!   vacated; they are the negative control of the compound test (forcing it
//!   true moves them into (2)).
//! * (3) `edge_without_bba`: two epistemic edges created over HTTP, one known
//!   by its create provenance row (written by the real
//!   `ProvenanceRepository::append`) and one by its signer (the API's own
//!   signer agent, named by `epigraph_api::edge_signer::SIGNER_DISPLAY_NAME`),
//!   both with a source that would wire today, and an MCP-shaped one (signed
//!   by another agent, with the create row the link tools leave) whose source is factorless;
//!   controls: an edge with a live edge-keyed BBA, one
//!   whose edge-keyed BBA is retracted (the wire's "ever wired" test counts
//!   it), an out-of-force edge, and the structural `decomposes_to` edges.
//! * (4) `edge_bba_off_endpoint`: an edge wired onto its target, then
//!   re-targeted to the target's successor the way a supersede moves it
//!   (`migrate_superseded_edges`: the edge moves, its BBA does not). It is
//!   wired, so it is not in (3).
//!
//! The categorisation is asserted exactly, and every category is pinned by a
//! mutation of the audit that turns its arm red (recorded in the commit).
//! The read-only half: the report's `transaction_read_only` is read inside the
//! audit's transaction, and every table the audit reads is byte-identical
//! before and after it. The binary is driven end to end too: its JSONL, its
//! refusal of an existing `--out`, and its refusal without a configured
//! maintenance DSN.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use epigraph_cli::cache_owner_audit::{run_read_only, Options, Report};
use epigraph_db::{FrameRepository, MassFunctionRepository};
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_cache_owner_audit");

async fn frame_named(pool: &PgPool, name: &str) -> Uuid {
    let existing: Option<Uuid> = sqlx::query_scalar("SELECT id FROM frames WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await
        .expect("read the frame");
    if let Some(id) = existing {
        return id;
    }
    FrameRepository::create(pool, name, None, &["TRUE".to_string(), "FALSE".to_string()])
        .await
        .expect("create the frame")
        .id
}

/// A live input BBA by `agent` (perspective `perspective`, if any).
async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid, edge: Option<Uuid>) -> Uuid {
    let masses = serde_json::json!({"0": 0.6, "0,1": 0.4});
    match edge {
        Some(edge) => {
            MassFunctionRepository::store_in_slot(
                pool,
                claim,
                frame,
                Some(agent),
                epigraph_db::BbaSlot::Edge(edge),
                &masses,
                None,
                Some("discount"),
                Some(1.0),
                None,
                "unknown",
                None,
            )
            .await
        }
        None => {
            MassFunctionRepository::store_with_perspective(
                pool,
                claim,
                frame,
                Some(agent),
                None,
                &masses,
                None,
                Some("discount"),
                Some(1.0),
                None,
                "unknown",
                None,
            )
            .await
        }
    }
    .expect("store the BBA")
}

async fn retract(pool: &PgPool, row: Uuid, by: Uuid) {
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = 'd33a5c9f audit fixture' WHERE id = $1",
    )
    .bind(row)
    .bind(by)
    .execute(pool)
    .await
    .expect("retract the BBA");
}

/// Set the claim's cache, recording `frame`.
async fn cache(pool: &PgPool, claim: Uuid, belief: f64, plausibility: f64, frame: Option<Uuid>) {
    sqlx::query(
        "UPDATE claims SET belief = $2, plausibility = $3, pignistic_prob = ($2 + $3) / 2, \
                belief_frame_id = $4 WHERE id = $1",
    )
    .bind(claim)
    .bind(belief)
    .bind(plausibility)
    .bind(frame)
    .execute(pool)
    .await
    .expect("set the cache");
}

/// Record `signer` as the edge's signer (the signature bytes are not checked
/// by the audit, only who signed).
async fn sign(pool: &PgPool, edge_id: Uuid, signer: Uuid) {
    sqlx::query("UPDATE edges SET signer_id = $2, signature = $3 WHERE id = $1")
        .bind(edge_id)
        .bind(signer)
        .bind(vec![7u8; 64])
        .execute(pool)
        .await
        .expect("sign the edge");
}

/// An agent registered the way `epigraph-api` registers its own edge signer.
async fn api_signer_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type) \
         VALUES ($1, $2, $3, 'system')",
    )
    .bind(id)
    .bind(id.as_bytes().repeat(2))
    .bind(epigraph_api::edge_signer::SIGNER_DISPLAY_NAME)
    .execute(pool)
    .await
    .expect("the API signer agent");
    id
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', $4)",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("seed the edge");
    id
}

/// The BBA the edge wire stores: on the target, keyed on the edge.
async fn edge_bba(pool: &PgPool, edge_id: Uuid, target: Uuid, frame: Uuid, agent: Uuid) -> Uuid {
    bba(pool, target, frame, agent, Some(edge_id)).await
}

/// The `provenance_log` row an edge create leaves, over HTTP or MCP, through
/// the same repository append (`epigraph_db::WriteRecord::edge_created`).
async fn create_provenance(pool: &PgPool, edge_id: Uuid) {
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $2, 'd33a5c9f-audit-client', 'human', ARRAY['edges:write'], \
                 ARRAY['edges:write'], 'active', now(), now())",
    )
    .bind(client)
    .bind(client.to_string())
    .execute(pool)
    .await
    .expect("an oauth client");
    epigraph_db::ProvenanceRepository::append(
        pool,
        "edge",
        edge_id,
        "create",
        client,
        client,
        &[epigraph_db::repos::provenance::AUTO_POLICY_AUTHORIZER_ID],
        "auto_policy",
        blake3::hash(edge_id.as_bytes()).as_bytes(),
        &[],
        Uuid::new_v4(),
        &["edges:write".to_string()],
        None,
    )
    .await
    .expect("the create provenance row");
}

struct World {
    author: Uuid,
    owned: Uuid,
    repointed: Uuid,
    unrecorded: Uuid,
    compound_live: Uuid,
    compound_retracted: Uuid,
    stale_retracted: Uuid,
    vacated_retracted: Uuid,
    binary_truth: Uuid,
    claim_validity: Uuid,
    http_edge: Uuid,
    signed_edge: Uuid,
    mcp_edge: Uuid,
    retargeted_edge: Uuid,
    api_signer: Uuid,
}

async fn seed_world(pool: &PgPool) -> World {
    let (agent, _) = viewer_fixture::seed_agent_with_group(pool, "d33a5c9f-audit").await;
    let binary_truth = frame_named(pool, "binary_truth").await;
    let claim_validity = frame_named(pool, "claim_validity").await;
    let claim = |c: &'static str| viewer_fixture::seed_public_claim(pool, agent, c);

    // (1) controls and rows.
    let owned = claim("audit: cache recorded on its owner").await;
    bba(pool, owned, binary_truth, agent, None).await;
    cache(pool, owned, 0.6, 1.0, Some(binary_truth)).await;

    // The re-pointed cache also holds a second writer's claim_validity BBA,
    // since retracted: the residual retract path (a non-owner's retraction on
    // the recorded, non-owner frame; the refold on the owner frame is refused
    // by migration 114's non-owner rule) leaves exactly this state, and it is
    // still category (1).
    let repointed = claim("audit: cache re-pointed to claim_validity").await;
    bba(pool, repointed, binary_truth, agent, None).await;
    bba(pool, repointed, claim_validity, agent, None).await;
    let (second_writer, _) = viewer_fixture::seed_agent_with_group(pool, "d33a5c9f-audit-2").await;
    let row = bba(pool, repointed, claim_validity, second_writer, None).await;
    retract(pool, row, second_writer).await;
    cache(pool, repointed, 0.3, 0.9, Some(claim_validity)).await;

    let unrecorded = claim("audit: cache recording no frame").await;
    bba(pool, unrecorded, binary_truth, agent, None).await;
    cache(pool, unrecorded, 0.6, 1.0, None).await;

    let uncached = claim("audit: input but no cache").await;
    bba(pool, uncached, binary_truth, agent, None).await;

    let retired = claim("audit: re-pointed but no longer current").await;
    bba(pool, retired, binary_truth, agent, None).await;
    bba(pool, retired, claim_validity, agent, None).await;
    cache(pool, retired, 0.3, 0.9, Some(claim_validity)).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(pool)
        .await
        .expect("retire the claim");

    // (2) compounds: an in-force `decomposes_to` out-edge to a current leaf.
    let leaf = claim("audit: compound leaf").await;
    let compound_live = claim("audit: compound with a live BBA and a cache").await;
    edge(pool, compound_live, leaf, "decomposes_to").await;
    bba(pool, compound_live, binary_truth, agent, None).await;
    cache(pool, compound_live, 0.6, 1.0, Some(binary_truth)).await;

    let compound_retracted = claim("audit: compound whose only BBA is retracted").await;
    edge(pool, compound_retracted, leaf, "decomposes_to").await;
    let row = bba(pool, compound_retracted, binary_truth, agent, None).await;
    retract(pool, row, agent).await;
    cache(pool, compound_retracted, 0.6, 1.0, Some(binary_truth)).await;

    let compound_uncached = claim("audit: compound with no cache").await;
    edge(pool, compound_uncached, leaf, "decomposes_to").await;
    bba(pool, compound_uncached, binary_truth, agent, None).await;

    // Beside (2): non-compounds with no owner left (their only BBA is
    // retracted), one still serving the retracted fold, one vacated.
    let stale_retracted = claim("audit: non-compound serving a retracted fold").await;
    let row = bba(pool, stale_retracted, binary_truth, agent, None).await;
    retract(pool, row, agent).await;
    cache(pool, stale_retracted, 0.6, 1.0, Some(binary_truth)).await;

    let vacated_retracted = claim("audit: non-compound vacated after its retraction").await;
    let row = bba(pool, vacated_retracted, binary_truth, agent, None).await;
    retract(pool, row, agent).await;
    cache(pool, vacated_retracted, 0.0, 1.0, Some(binary_truth)).await;

    // (3) edges. A source with a confident cache (the wire would store a BBA
    // from it today) and a factorless one.
    let strong_source = claim("audit: confident edge source").await;
    cache(pool, strong_source, 0.9, 0.95, Some(binary_truth)).await;
    let factorless_source = claim("audit: factorless edge source").await;
    let target = claim("audit: edge target").await;

    let http_edge = edge(pool, strong_source, target, "supports").await;
    create_provenance(pool, http_edge).await;
    let signed_edge = edge(pool, strong_source, target, "supports").await;
    let api_signer = api_signer_agent(pool).await;
    sign(pool, signed_edge, api_signer).await;
    let mcp_edge = edge(pool, factorless_source, target, "supports").await;
    sign(pool, mcp_edge, agent).await;
    // The MCP link tools leave the same create row (backlog 49efaec1).
    create_provenance(pool, mcp_edge).await;

    let wired = edge(pool, strong_source, target, "corroborates").await;
    edge_bba(pool, wired, target, binary_truth, agent).await;
    let wired_then_retracted = edge(pool, strong_source, target, "refutes").await;
    let row = edge_bba(pool, wired_then_retracted, target, binary_truth, agent).await;
    retract(pool, row, agent).await;

    // (4): wired onto `retired_target`, then re-targeted to its successor as
    // `migrate_superseded_edges` does (`UPDATE edges SET target_id`), which
    // moves no mass function.
    let retired_target = claim("audit: superseded edge target").await;
    let successor = claim("audit: the superseded target's successor").await;
    let retargeted_edge = edge(pool, strong_source, retired_target, "supports").await;
    edge_bba(pool, retargeted_edge, retired_target, binary_truth, agent).await;
    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(retargeted_edge)
        .bind(successor)
        .execute(pool)
        .await
        .expect("re-target the edge");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired_target)
        .execute(pool)
        .await
        .expect("retire the old target");

    let out_of_force = edge(pool, strong_source, target, "supports").await;
    create_provenance(pool, out_of_force).await;
    sqlx::query(
        "UPDATE edges SET valid_from = now() - interval '2 days', \
                          valid_to = now() - interval '1 day' WHERE id = $1",
    )
    .bind(out_of_force)
    .execute(pool)
    .await
    .expect("take the edge out of force");

    World {
        author: agent,
        owned,
        repointed,
        unrecorded,
        compound_live,
        compound_retracted,
        stale_retracted,
        vacated_retracted,
        binary_truth,
        claim_validity,
        http_edge,
        signed_edge,
        mcp_edge,
        retargeted_edge,
        api_signer,
    }
}

async fn try_audit(pool: &PgPool, opts: &Options) -> Result<Report, String> {
    let (_scoped, viewer) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("a connection");
    run_read_only(&mut conn, &viewer, opts, &mut Vec::new()).await
}

async fn audit(pool: &PgPool, opts: &Options) -> (Report, Vec<serde_json::Value>) {
    let (_scoped, viewer) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("a connection");
    let mut out = Vec::new();
    let report = run_read_only(&mut conn, &viewer, opts, &mut out)
        .await
        .expect("the audit");
    let lines = std::str::from_utf8(&out)
        .expect("utf-8 findings")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON line"))
        .collect();
    (report, lines)
}

fn ids_of(lines: &[serde_json::Value], category: &str, key: &str) -> BTreeSet<Uuid> {
    lines
        .iter()
        .filter(|l| l["category"] == category)
        .map(|l| l[key].as_str().expect("an id").parse().expect("a uuid"))
        .collect()
}

fn set(ids: &[Uuid]) -> BTreeSet<Uuid> {
    ids.iter().copied().collect()
}

/// Every table the audit reads, whole: what the audit must not move.
async fn snapshot(pool: &PgPool) -> Vec<Option<String>> {
    let mut out = Vec::new();
    for table in [
        "claims",
        "mass_functions",
        "edges",
        "provenance_log",
        "frames",
        "claim_frames",
        "perspectives",
    ] {
        out.push(
            sqlx::query_scalar(&format!(
                "SELECT md5(string_agg(to_jsonb(t)::text, '|' ORDER BY to_jsonb(t)::text)) \
                   FROM {table} t"
            ))
            .fetch_one(pool)
            .await
            .expect("snapshot a table"),
        );
    }
    out
}

/// A create row on an edge an API signer signed counts beside its signature:
/// the row is disregarded only under another agent's signature.
///
/// Mutation: the row trusted on an unsigned edge only -> `http_provenance` is
/// false here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_row_on_an_api_signed_edge_counts(pool: PgPool) {
    let w = seed_world(&pool).await;
    create_provenance(&pool, w.signed_edge).await;
    let (report, lines) = audit(&pool, &Options::default()).await;
    let line = lines
        .iter()
        .find(|l| l["edge_id"] == w.signed_edge.to_string())
        .expect("the edge's line");
    assert_eq!(line["http_signed"], true);
    assert_eq!(line["http_provenance"], true);
    assert_eq!(report.edges_without_bba_http_provenance, 2);
    assert_eq!(report.edges_without_bba_http.count, 2, "counted once");
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_category_holds_exactly_its_seeded_rows(pool: PgPool) {
    let w = seed_world(&pool).await;
    let (report, lines) = audit(&pool, &Options::default()).await;

    // (1): the re-pointed cache and the cache recording no frame; not the
    // owned cache, the uncached claim or the retired claim.
    assert_eq!(
        ids_of(&lines, "repointed_cache", "claim_id"),
        set(&[w.repointed, w.unrecorded]),
        "category (1)"
    );
    assert_eq!(report.repointed_cache.count, 2);
    assert_eq!(report.repointed_cache_unrecorded_frame, 1);
    let line = lines
        .iter()
        .find(|l| l["claim_id"] == w.repointed.to_string())
        .expect("the re-pointed claim's line");
    assert_eq!(line["stored_frame_id"], w.claim_validity.to_string());
    assert_eq!(
        line["owner_frame_id"],
        w.binary_truth.to_string(),
        "the owner rule elects binary_truth over claim_validity"
    );
    assert!(
        !ids_of(&lines, "repointed_cache", "claim_id").contains(&w.owned),
        "a cache recorded on its owner is no finding"
    );

    // (2): both cached compounds, the retracted-only one included; not the
    // uncached compound.
    assert_eq!(
        ids_of(&lines, "compound_cached", "claim_id"),
        set(&[w.compound_live, w.compound_retracted]),
        "category (2)"
    );
    assert_eq!(report.compound_cached.count, 2);

    // Beside (2): the two non-compounds with no owner, each flagged; only the
    // one still serving the retracted fold is counted as damage.
    assert_eq!(
        ids_of(&lines, "ownerless_cached", "claim_id"),
        set(&[w.stale_retracted, w.vacated_retracted]),
        "ownerless non-compounds"
    );
    assert_eq!(report.ownerless_cached.count, 2);
    assert_eq!(report.ownerless_cached_retracted_not_vacuous, 1);
    let claim_field = |claim: Uuid, key: &str| {
        lines
            .iter()
            .find(|l| l["claim_id"] == claim.to_string())
            .expect("the claim's line")[key]
            .clone()
    };
    assert_eq!(claim_field(w.stale_retracted, "all_retracted"), true);
    assert_eq!(claim_field(w.stale_retracted, "vacuous"), false);
    assert_eq!(claim_field(w.vacated_retracted, "all_retracted"), true);
    assert_eq!(claim_field(w.vacated_retracted, "vacuous"), true);

    // (3): the three unwired epistemic edges, the two HTTP ones flagged, each
    // by its own marker; not the wired, the retracted-wire, the out-of-force
    // or the structural edges.
    assert_eq!(
        ids_of(&lines, "edge_without_bba", "edge_id"),
        set(&[w.http_edge, w.signed_edge, w.mcp_edge]),
        "category (3)"
    );
    assert_eq!(report.edges_without_bba.count, 3);
    assert_eq!(report.edges_without_bba_http.count, 2);
    assert_eq!(report.edges_without_bba_http_signed, 1);
    assert_eq!(report.edges_without_bba_http_provenance, 1);
    assert_eq!(report.edges_without_bba_http_would_wire, 2);
    assert_eq!(report.api_signer_agents.len(), 1);
    let field = |edge: Uuid, key: &str| {
        lines
            .iter()
            .find(|l| l["edge_id"] == edge.to_string())
            .expect("the edge's line")[key]
            .clone()
    };
    assert_eq!(field(w.http_edge, "http_provenance"), true);
    assert_eq!(field(w.http_edge, "http_signed"), false);
    assert_eq!(field(w.signed_edge, "http_signed"), true);
    assert_eq!(field(w.signed_edge, "http_provenance"), false);
    for e in [w.http_edge, w.signed_edge] {
        assert_eq!(field(e, "http_created"), true);
        assert_eq!(field(e, "source_state"), "would_wire");
    }
    assert_eq!(
        field(w.mcp_edge, "http_created"),
        false,
        "a signature by another agent is no HTTP origin, whatever its create row"
    );
    assert_eq!(field(w.mcp_edge, "http_provenance"), false);
    assert_eq!(field(w.mcp_edge, "source_state"), "factorless");
    assert_eq!(
        report.epistemic_relationships,
        vec![
            "corroborates".to_string(),
            "refutes".to_string(),
            "supports".to_string()
        ],
        "decomposes_to is structural: the wire's own gate leaves it out"
    );
    // (4): the re-targeted edge is wired (its BBA sits on the retired
    // target), so it is listed apart from (3), never in it.
    assert_eq!(
        ids_of(&lines, "edge_bba_off_endpoint", "edge_id"),
        set(&[w.retargeted_edge]),
        "category (4)"
    );
    assert_eq!(report.edges_bba_off_endpoint.count, 1);
    // Six in-force epistemic edges: the three findings, the wired one, the
    // retracted-wire one and the re-targeted one (the out-of-force edge is
    // not scanned).
    assert_eq!(report.edges_scanned, 6);

    assert!(report.claims_complete && report.edges_complete);
    assert_eq!(lines.len(), 10, "one line per finding: {lines:?}");

    // An operator-named signer (`--api-signer`) counts as HTTP origin too.
    let (named, _) = audit(
        &pool,
        &Options {
            api_signers: vec![w.author],
            ..Options::default()
        },
    )
    .await;
    assert_eq!(named.edges_without_bba_http.count, 3);
    assert_eq!(named.edges_without_bba_http_signed, 2);
}

/// The audit names the API's signer by the API's own constant (this crate
/// does not link the API outside its tests).
#[test]
fn the_api_signer_name_is_the_apis() {
    assert_eq!(
        epigraph_cli::cache_owner_audit::API_SIGNER_DISPLAY_NAME,
        epigraph_api::edge_signer::SIGNER_DISPLAY_NAME
    );
}

/// `agents.display_name` is not unique: a second agent registered under the
/// API signer's name would turn its own edges into "HTTP" ones. The audit
/// refuses an ambiguous name until the signer is named, and then counts only
/// the named agent.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ambiguous_signer_name_refuses_until_the_signer_is_named(pool: PgPool) {
    let w = seed_world(&pool).await;
    let (one, _) = audit(&pool, &Options::default()).await;
    assert_eq!(one.api_signer_agents, vec![w.api_signer]);
    assert_eq!(one.edges_without_bba_http_signed, 1);

    let impostor = api_signer_agent(&pool).await;
    let refused = try_audit(&pool, &Options::default()).await;
    let err = refused.expect_err("two agents carry the API signer's name");
    assert!(err.contains("--api-signer"), "{err}");

    let (named, _) = audit(
        &pool,
        &Options {
            api_signers: vec![w.api_signer],
            ..Options::default()
        },
    )
    .await;
    assert_eq!(named.api_signer_agents, vec![w.api_signer]);
    assert_eq!(named.api_signer_name_matches.len(), 2);
    assert_eq!(named.edges_without_bba_http_signed, 1);

    // The named list REPLACES the ambiguous name match: naming the impostor
    // alone leaves the API-signed edge unmarked.
    let (other, _) = audit(
        &pool,
        &Options {
            api_signers: vec![impostor],
            ..Options::default()
        },
    )
    .await;
    assert_eq!(other.api_signer_agents, vec![impostor]);
    assert_eq!(other.edges_without_bba_http_signed, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_runs_read_only_and_writes_nothing(pool: PgPool) {
    seed_world(&pool).await;
    let before = snapshot(&pool).await;
    let (report, lines) = audit(&pool, &Options::default()).await;
    assert!(!lines.is_empty(), "PREMISE: the audit found something");
    assert!(
        report.transaction_read_only,
        "the audit's transaction must be READ ONLY"
    );
    assert_eq!(report.transaction_isolation, "repeatable read");
    assert_eq!(
        snapshot(&pool).await,
        before,
        "the audit wrote to a table it reads"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_limit_truncates_each_pass_and_says_so(pool: PgPool) {
    seed_world(&pool).await;
    let (report, _) = audit(
        &pool,
        &Options {
            page_size: 2,
            limit: Some(3),
            sample: 1,
            ..Options::default()
        },
    )
    .await;
    assert_eq!(report.claims_scanned, 3);
    assert!(!report.claims_complete, "more claims are left");
    assert_eq!(report.edges_scanned, 3);
    assert!(!report.edges_complete, "three more edges are left");
    assert!(report.repointed_cache.sample.len() <= 1);

    // Paging alone (no limit) reaches the same totals as one page.
    let (paged, _) = audit(
        &pool,
        &Options {
            page_size: 1,
            ..Options::default()
        },
    )
    .await;
    let (whole, _) = audit(&pool, &Options::default()).await;
    assert_eq!(paged, whole);
}

// ------------------------------------------------------------- the binary

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_bin(dir: &Path, args: &[&str], database_url: &str, maintenance: Option<&str>) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", database_url)
        .env("RUST_LOG", "warn")
        .args(args)
        .current_dir(dir);
    if let Some(m) = maintenance {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    let out = cmd.output().expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("cache-owner-audit-{}", Uuid::new_v4().simple()));
        std::fs::create_dir(&p).expect("temp dir");
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_binary_writes_the_findings_and_refuses_what_it_must(pool: PgPool) {
    let w = seed_world(&pool).await;
    let url = viewer_fixture::database_url_for(&pool).await;
    let dir = Dir::new();
    let out = dir.0.join("findings.jsonl");
    let out_arg = out.to_str().expect("a utf-8 path");

    // No configured maintenance DSN: refused, and no file is left behind.
    let refused = run_bin(&dir.0, &["--out", out_arg], &url, None);
    assert_ne!(
        refused.code,
        Some(0),
        "an unset MAINTENANCE_DATABASE_URL must refuse"
    );
    assert!(!out.exists(), "a refused run creates no findings file");

    let before = snapshot(&pool).await;
    let ran = run_bin(&dir.0, &["--out", out_arg], &url, Some(&url));
    assert_eq!(
        ran.code,
        Some(0),
        "the run failed: {}\n{}",
        ran.stderr,
        ran.stdout
    );
    assert_eq!(
        snapshot(&pool).await,
        before,
        "the binary wrote to the database"
    );
    let report: serde_json::Value = serde_json::from_str(&ran.stdout).expect("a JSON summary");
    assert_eq!(report["transaction_read_only"], true);
    assert_eq!(report["repointed_cache"]["count"], 2);
    assert_eq!(report["compound_cached"]["count"], 2);
    assert_eq!(report["ownerless_cached"]["count"], 2);
    assert_eq!(report["edges_without_bba"]["count"], 3);
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&out)
        .expect("the findings file")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON line"))
        .collect();
    assert_eq!(
        ids_of(&lines, "repointed_cache", "claim_id"),
        set(&[w.repointed, w.unrecorded])
    );

    // An existing --out is never overwritten.
    let again = run_bin(&dir.0, &["--out", out_arg], &url, Some(&url));
    assert_ne!(again.code, Some(0), "an existing --out must refuse");
    assert_eq!(
        std::fs::read_to_string(&out)
            .expect("the findings file")
            .lines()
            .count(),
        lines.len(),
        "the refused run left the earlier findings alone"
    );
}
