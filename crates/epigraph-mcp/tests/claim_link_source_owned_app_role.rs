//! The MCP tools under migration 482 (backlog 63018764; ruling 88a74b48): a
//! link between two public claims is written, patched and retired by the
//! writers of its SOURCE claim's group.
//!
//! The server under test holds the APPLICATION role only (as `main.rs` builds
//! it) and each call carries the token of the person who acts. What these pin:
//! * `link_epistemic` / `batch_link_epistemic`: a teammate links from the
//!   team's public claim and the belief is wired; an outsider is refused
//!   `INVALID_REQUEST` with the coded `LNK01` text and leaves no edge and no
//!   belief record. The other way round, from their own claim, is open;
//! * `patch_edge` and `delete_edge`: any writer of the team, nobody else;
//! * `decide_match_candidate`: an outsider's promote is refused with the same
//!   code and the candidate stays pending;
//! * `resolve_backlog_item`: a basis of another team is refused with the same
//!   code and the item stays open;
//! * `challenge_claim` and `submit_ds_evidence` by an outsider on the team's
//!   public claim work as before;
//! * a document ingest that links FROM another team's public claim writes
//!   everything else and names the link it left out.
//!
//! The database rule itself is pinned in
//! `crates/epigraph-db/tests/claim_link_source_owned_482.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::types::{
    BatchLinkEpistemicParams, ChallengeclaimParams, DecideMatchCandidateParams, DeleteEdgeParams,
    IngestDocumentInlineParams, LinkEpistemicParams, PatchEdgeParams, ResolveBacklogItemParams,
    SubmitDsEvidenceParams,
};
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use rmcp::model::{CallToolResult, ErrorCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: row security binds epigraph_app");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(
        plain,
        epigraph_crypto::AgentSigner::generate(),
        embedder,
        false,
    )
    .with_scoped_pool(scoped)
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: vec!["claims:write".to_string(), "edges:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// A public claim owned by `group`, at the id `id`.
async fn public_claim(pool: &PgPool, id: Uuid, author: Uuid, group: Uuid, content: &str) -> Uuid {
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.7, $4, true, 'public', $5, ARRAY['backlog'])",
    )
    .bind(id)
    .bind(content)
    .bind(id.as_bytes().repeat(2))
    .bind(author)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

struct Cast {
    pool: PgPool,
    server: EpiGraphMcpFull,
    writer: Uuid,
    mate: Uuid,
    outsider: Uuid,
    team: Uuid,
    /// Public, the team's; its id sorts before `theirs`, so it is the source
    /// of a matcher edge between the two.
    ours: Uuid,
    /// Public, the outsider's.
    theirs: Uuid,
}

async fn cast(pool: PgPool) -> Cast {
    let (admin, _) = fixture::seed_human_operator(&pool, "482-admin").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "482-writer").await;
    let (mate, _) = fixture::seed_human_operator(&pool, "482-mate").await;
    let (outsider, outsider_g) = fixture::seed_human_operator(&pool, "482-outsider").await;
    let team = fixture::verb_team_group(&pool, "482 mcp team", admin).await;
    for agent in [writer, mate] {
        fixture::verb_team_group_add(&pool, team, agent, "writer").await;
    }
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let ours = public_claim(&pool, a.min(b), writer, team, "482 mcp: the team's claim").await;
    let theirs = public_claim(
        &pool,
        a.max(b),
        outsider,
        outsider_g,
        "482 mcp: the outsider's claim",
    )
    .await;
    // A source with a belief, so that a link has something to wire.
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.9, pignistic_prob = 0.85 \
          WHERE id = ANY($1)",
    )
    .bind(vec![ours, theirs])
    .execute(&pool)
    .await
    .expect("give the claims a belief");
    Cast {
        server: app_server(&pool).await,
        pool,
        writer,
        mate,
        outsider,
        team,
        ours,
        theirs,
    }
}

impl Cast {
    async fn viewer(&self, agent: Uuid) -> Viewer {
        Viewer::resolve(&self.pool, agent).await.expect("viewer")
    }

    async fn link(
        &self,
        agent: Uuid,
        source: Uuid,
        target: Uuid,
        relationship: &str,
    ) -> Result<Value, McpError> {
        tools::link_epistemic::link_epistemic(
            &self.server,
            &self.viewer(agent).await,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: relationship.to_string(),
                properties: Some(json!({"strength": 0.8})),
            },
            Some(&token(agent)),
        )
        .await
        .map(|r| json_of(&r))
    }

    /// Rows of the tables a link writes: edges, belief records, factors.
    async fn written(&self) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM edges), (SELECT count(*) FROM mass_functions), \
                    (SELECT count(*) FROM factors)",
        )
        .fetch_one(&self.pool)
        .await
        .expect("count")
    }

    async fn owner(&self, edge: Uuid) -> (Uuid, String) {
        sqlx::query_as("SELECT owner_group_id, visibility::text FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&self.pool)
            .await
            .expect("the edge")
    }

    async fn patch(&self, agent: Uuid, edge: Uuid) -> Result<CallToolResult, McpError> {
        tools::edge_mutation::patch_edge(
            &self.server,
            &self.viewer(agent).await,
            PatchEdgeParams {
                edge_id: edge.to_string(),
                valid_to: None,
                properties: Some(json!({"note": "patched"})),
            },
            Some(&token(agent)),
        )
        .await
    }

    async fn delete(&self, agent: Uuid, edge: Uuid) -> Result<CallToolResult, McpError> {
        tools::edge_mutation::delete_edge(
            &self.server,
            &self.viewer(agent).await,
            DeleteEdgeParams {
                edge_id: edge.to_string(),
            },
            Some(&token(agent)),
        )
        .await
    }
}

fn json_of(r: &CallToolResult) -> Value {
    serde_json::from_str(
        &r.content
            .first()
            .expect("content")
            .as_text()
            .expect("text")
            .text,
    )
    .expect("a JSON answer")
}

fn id_of(v: &Value) -> Uuid {
    v.as_str().expect("an id").parse().expect("a uuid")
}

/// A denial that carries `LNK01` and says what the caller can do, and names no
/// group.
fn assert_lnk01(e: &McpError, team: Uuid, what: &str) {
    assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{what}: {e:?}");
    assert!(e.message.contains("LNK01"), "{what}: {}", e.message);
    let all = format!("{} {:?}", e.message, e.data);
    for hidden in [team.to_string().as_str(), "482 mcp team"] {
        assert!(!all.contains(hidden), "{what}: {all}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_teammate_links_from_the_teams_public_claim_and_an_outsider_is_refused(pool: PgPool) {
    let c = cast(pool).await;

    let before = c.written().await;
    for relationship in ["supports", "contradicts"] {
        let e = c
            .link(c.outsider, c.ours, c.theirs, relationship)
            .await
            .expect_err("an outsider links from the team's claim");
        assert_lnk01(&e, c.team, relationship);
    }
    // Rows of a batch are refused one by one, with the same code.
    let batch: BatchLinkEpistemicParams = serde_json::from_value(json!({
        "mode": "per_edge",
        "edges": [
            {"source_claim_id": c.ours, "target_claim_id": c.theirs, "relationship": "supports"}
        ]
    }))
    .expect("batch params");
    let answer = tools::batch_link_epistemic::batch_link_epistemic(
        &c.server,
        &c.viewer(c.outsider).await,
        batch,
        Some(&token(c.outsider)),
    )
    .await
    .expect("a per_edge batch answers per row");
    assert!(answer_text(&answer).contains("LNK01"), "{answer:?}");
    assert_eq!(
        c.written().await,
        before,
        "a refused link leaves no edge, no belief record and no factor"
    );

    let made = c
        .link(c.writer, c.ours, c.theirs, "supports")
        .await
        .expect("a team writer links from the team's claim");
    assert_eq!(made["belief_wired"], json!(true), "{made}");
    assert_eq!(made["owned_by_caller"], json!(true), "{made}");
    assert_eq!(
        c.owner(id_of(&made["edge_id"])).await,
        (c.team, "public".to_string())
    );

    // From their own claim, the outsider links as before.
    let back = c
        .link(c.outsider, c.theirs, c.ours, "supports")
        .await
        .expect("an outsider links from its own claim");
    assert_eq!(back["belief_wired"], json!(true), "{back}");
}

fn answer_text(r: &CallToolResult) -> String {
    r.content
        .first()
        .expect("content")
        .as_text()
        .expect("text")
        .text
        .clone()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_teammate_patches_and_deletes_the_link_and_an_outsider_does_not(pool: PgPool) {
    let c = cast(pool).await;
    let made = c
        .link(c.writer, c.ours, c.theirs, "supports")
        .await
        .expect("the team's link");
    let edge = id_of(&made["edge_id"]);
    // The outsider owns the target, and that gives no hold on the link.
    c.patch(c.outsider, edge)
        .await
        .expect_err("an outsider patches the team's link");
    c.delete(c.outsider, edge)
        .await
        .expect_err("an outsider deletes the team's link");
    c.patch(c.mate, edge)
        .await
        .expect("a teammate patches a link another member wrote");
    c.delete(c.mate, edge)
        .await
        .expect("a teammate deletes a link another member wrote");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_promote_is_refused_and_the_candidate_stays_pending(pool: PgPool) {
    let c = cast(pool).await;
    let candidate: Uuid = sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES ($1, $2, 0.97, '{}'::jsonb, 'pending') RETURNING id",
    )
    .bind(c.ours)
    .bind(c.theirs)
    .fetch_one(&c.pool)
    .await
    .expect("seed a candidate");
    let status = || async {
        sqlx::query_as::<_, (String, Option<Uuid>)>(
            "SELECT status, decided_by FROM match_candidates WHERE id = $1",
        )
        .bind(candidate)
        .fetch_one(&c.pool)
        .await
        .expect("the candidate")
    };
    let promote = |agent: Uuid| {
        let c = &c;
        async move {
            tools::matching::decide_match_candidate(
                &c.server,
                &c.viewer(agent).await,
                DecideMatchCandidateParams {
                    candidate_id: candidate.to_string(),
                    verdict: "promote".to_string(),
                },
                Some(&token(agent)),
            )
            .await
        }
    };

    let before = c.written().await;
    let e = promote(c.outsider)
        .await
        .expect_err("the source is the team's claim");
    assert_lnk01(&e, c.team, "promote");
    assert_eq!(status().await, ("pending".to_string(), None));
    assert_eq!(c.written().await, before);

    promote(c.mate).await.expect("a team writer promotes");
    assert_eq!(status().await, ("promoted".to_string(), Some(c.mate)));
    let owner: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND properties->>'source' = 'cross_source_matcher'",
    )
    .bind(c.ours)
    .bind(c.theirs)
    .fetch_one(&c.pool)
    .await
    .expect("the matcher edge");
    assert_eq!(owner, c.team);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_based_on_another_teams_claim_is_refused_with_the_code(pool: PgPool) {
    let c = cast(pool).await;
    let resolve = |basis: Uuid| {
        let c = &c;
        async move {
            let params: ResolveBacklogItemParams = serde_json::from_value(json!({
                "original_id": c.theirs,
                "resolution_content": format!("482 mcp: resolved on the basis of {basis}"),
                "basis_claim_ids": [basis]
            }))
            .expect("params");
            tools::claims::resolve_backlog_item(
                &c.server,
                &c.viewer(c.outsider).await,
                params,
                Some(&token(c.outsider)),
            )
            .await
        }
    };
    let labels = || async {
        sqlx::query_scalar::<_, Vec<String>>("SELECT labels FROM claims WHERE id = $1")
            .bind(c.theirs)
            .fetch_one(&c.pool)
            .await
            .expect("labels")
    };
    let e = resolve(c.ours).await.expect_err("the team's basis");
    assert_lnk01(&e, c.team, "resolve");
    assert!(!labels().await.contains(&"resolved".to_string()));

    let own_g: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(c.theirs)
        .fetch_one(&c.pool)
        .await
        .expect("group");
    let own = public_claim(
        &c.pool,
        Uuid::new_v4(),
        c.outsider,
        own_g,
        "482 mcp: the outsider's own basis",
    )
    .await;
    resolve(own).await.expect("a basis of the caller's own");
    assert!(labels().await.contains(&"resolved".to_string()));
}

/// Contributions of an outsider on the team's public claim are not links from
/// it, and land as they did.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_challenge_and_evidence_on_the_teams_claim_still_land(pool: PgPool) {
    let c = cast(pool).await;
    let viewer = c.viewer(c.outsider).await;
    tools::challenges::challenge_claim(
        &c.server,
        &viewer,
        ChallengeclaimParams {
            claim_id: c.ours.to_string(),
            challenge_type: "insufficient_evidence".to_string(),
            explanation: "482 mcp: an outsider asks for more".to_string(),
        },
        Some(&token(c.outsider)),
    )
    .await
    .expect("an outsider challenges the team's public claim");
    let challenges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM challenges WHERE claim_id = $1 AND challenger_id = $2",
    )
    .bind(c.ours)
    .bind(c.outsider)
    .fetch_one(&c.pool)
    .await
    .expect("count");
    assert_eq!(challenges, 1);

    let mut conn = c.pool.acquire().await.expect("acquire");
    let frame = tools::ds_auto::ensure_binary_frame(&mut conn, &viewer)
        .await
        .expect("the binary frame");
    drop(conn);
    let params: SubmitDsEvidenceParams = serde_json::from_value(json!({
        "claim_id": c.ours,
        "frame_id": frame,
        "hypothesis_index": 0,
        "masses": {"0": 0.6, "~": 0.4}
    }))
    .expect("params");
    tools::ds::submit_ds_evidence(&c.server, &viewer, params, Some(&token(c.outsider)))
        .await
        .expect("an outsider's belief evidence on the team's public claim");
    let masses: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(c.ours)
    .bind(c.outsider)
    .fetch_one(&c.pool)
    .await
    .expect("count");
    assert_eq!(masses, 1);
}

fn doc(doi: &str, atoms: &[&str], relationships: Value) -> DocumentExtraction {
    serde_json::from_value(json!({
        "source": {"title": format!("482 {doi}"), "doi": doi,
                   "source_type": "Paper", "authors": []},
        "thesis": format!("482 thesis of {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": format!("482 paragraph of {doi}."),
            "atoms": atoms,
            "generality": atoms.iter().map(|_| 3).collect::<Vec<u8>>(), "confidence": 0.8
        }]}],
        "relationships": relationships
    }))
    .expect("extraction")
}

/// Decision 6: a document whose atom converges on another owner's public claim
/// and links FROM it is ingested whole but for that link, which the answer
/// names.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_leaves_out_and_names_a_link_from_another_owners_claim(pool: PgPool) {
    let first = app_server(&pool).await;
    let second = app_server(&pool).await;
    let shared = "482 mcp: an atom both documents state.";
    let fresh = "482 mcp: an atom only the second document states.";
    let ingest = |server: EpiGraphMcpFull, extraction: DocumentExtraction| {
        let pool = pool.clone();
        async move {
            let viewer = fixture::public_viewer(&pool).await;
            json_of(
                &tools::ingestion::ingest_document_inline(
                    &server,
                    &viewer,
                    IngestDocumentInlineParams {
                        extraction,
                        wait: Some(true),
                        visibility: Some("public".to_string()),
                        group_id: None,
                        workflow_id: None,
                        refuse_other_scope_copy: None,
                    },
                    None,
                )
                .await
                .expect("the ingest succeeds"),
            )
        }
    };
    let one = ingest(first, doc("10.9999/482-first", &[shared], json!([]))).await;
    assert!(one.get("refused_source_links").is_none(), "{one}");

    let atom = |i: usize| format!("sections/0/paragraphs/0/atoms/{i}");
    let doi = "10.9999/482-second";
    let two = ingest(
        second,
        doc(
            doi,
            &[shared, fresh],
            json!([
                {"source_path": atom(0), "target_path": atom(1), "relationship": "supports"},
                {"source_path": atom(1), "target_path": atom(0), "relationship": "refines"}
            ]),
        ),
    )
    .await;
    let claim_of = |content: &str| {
        let (pool, content) = (pool.clone(), content.to_string());
        async move {
            sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT c.id, c.owner_group_id FROM claims c \
                   JOIN edges pc ON pc.target_id = c.id AND pc.relationship = 'asserts' \
                   JOIN papers p ON p.id = pc.source_id \
                  WHERE p.doi = $1 AND c.content = $2",
            )
            .bind(doi)
            .bind(content)
            .fetch_one(&pool)
            .await
            .expect("the second paper asserts the atom")
        }
    };
    let (shared_id, shared_owner) = claim_of(shared).await;
    let (fresh_id, fresh_owner) = claim_of(fresh).await;
    assert_ne!(
        shared_owner, fresh_owner,
        "CALIBRATION: converged on the first ingester's claim"
    );
    assert_ne!(
        shared_owner,
        Uuid::nil(),
        "CALIBRATION: a real group owns it"
    );
    assert_eq!(
        two["refused_source_links"],
        json!([{"source_id": shared_id, "target_id": fresh_id, "relationship": "supports"}]),
        "the answer names the one link left out: {two}"
    );
    let links: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT source_id, target_id, owner_group_id FROM edges \
          WHERE source_type = 'claim' AND target_type = 'claim' \
            AND source_id = ANY($1) AND target_id = ANY($1)",
    )
    .bind(vec![shared_id, fresh_id])
    .fetch_all(&pool)
    .await
    .expect("links");
    assert_eq!(
        links,
        vec![(fresh_id, shared_id, fresh_owner)],
        "the document's own link is written, its source claim's owner's"
    );
}
