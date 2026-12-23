//! Migration 365 (backlog 8f7182ed): a level-2 paragraph claim keeps the
//! paragraph verbatim and stays team-scoped; the database refuses every write
//! that would make one public when the paper whose ingest created it has no
//! licence that permits retention (`epigraph_passage_retention_permitted`,
//! 349; an unset licence does not permit).
//!
//! Every write here runs through the PRODUCTION writers on the application
//! role: the document walk (`do_ingest_document`) and the `publicize_claims`
//! / `share_claims_with_team` tools, on a server whose pools are downgraded to
//! `epigraph_app` (NOSUPERUSER, NOBYPASSRLS). Fixtures (licences, teams,
//! memberships) are seeded on the superuser pool or through the operator's
//! licence definer.
//!
//! # Verified to fail
//!
//! Without migration 365 (measured, the file removed from the migrations
//! directory), the three refusal tests fail: the closed-licence publicize and
//! the team admin's publicize succeed, and the public ingest of a closed paper
//! is written. The two control tests pass with or without it, as controls
//! must. Each mutation of 365 alone fails the test named (measured):
//!
//! * the `created_claim = 'true'` condition dropped from the claims guard:
//!   `a_converged_paragraph_and_the_other_levels_publicize`, at the claim a
//!   closed paper's ingest only converged on;
//! * the claims update trigger's level condition dropped:
//!   `a_converged_paragraph_and_the_other_levels_publicize`, at the thesis;
//! * the edges trigger dropped: `a_public_ingest_of_a_closed_paper_is_refused`;
//! * the claims guard reading only an IN-FORCE creating record (the in-force
//!   condition put back):
//!   `retracting_the_creating_record_does_not_unblock_the_publicize`, at the
//!   publicize after `delete_edge` (review finding: the bypass in two calls).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_db::visibility::Viewer;
use epigraph_db::{PaperRepository, ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::edge_mutation::{do_delete_edge, do_patch_edge};
use epigraph_mcp::tools::ingestion::do_ingest_document;
use epigraph_mcp::tools::visibility::{publicize_claims, share_claims_with_team};
use epigraph_mcp::types::{
    DeleteEdgeParams, PatchEdgeParams, PublicizeClaimsParams, ShareClaimsWithTeamParams,
};
use sqlx::PgPool;
use uuid::Uuid;

/// A server on the application role, as `bin` builds one.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = common::build_scoped_test_server(plain, scoped);
    server.server_agent_id().await.expect("server agent");
    server
}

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

fn paragraph_of(doi: &str) -> String {
    format!("Publisher paragraph of {doi}, which only its licence may republish, verbatim.")
}

/// One thesis (level 0), one section (level 1), one paragraph (level 2) and
/// one atom (level 3).
fn extraction(doi: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"title": format!("Paper {doi}"), "doi": doi, "source_type": "Paper",
                   "authors": []},
        "thesis": format!("Thesis of {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": format!("Results of {doi}"), "paragraphs": [{
            "text": paragraph_of(doi),
            "atoms": [format!("Atom of {doi}")],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction")
}

async fn ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doi: &str,
    choice: VisibilityChoice,
) -> Result<(), McpError> {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    do_ingest_document(
        server,
        &viewer,
        &extraction(doi),
        Some(&token(agent)),
        choice,
    )
    .await
    .map(|_| ())
}

/// The id of the claim at `level` the ingest of `doi` CREATED (its
/// `created_claim` record), read on the superuser pool.
async fn claim_at(pool: &PgPool, doi: &str, level: i32) -> Uuid {
    sqlx::query_scalar(
        "SELECT c.id FROM claims c \
           JOIN edges e ON e.target_id = c.id AND e.relationship = 'ingested_claim' \
                       AND (e.properties ->> 'created_claim') = 'true' \
           JOIN papers p ON p.id = e.source_id \
          WHERE p.doi = $1 AND (c.properties ->> 'level')::int = $2",
    )
    .bind(doi)
    .bind(level)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("the level-{level} claim of {doi}: {e}"))
}

async fn visibility_of(pool: &PgPool, claim: Uuid) -> String {
    sqlx::query_scalar("SELECT visibility::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("visibility")
}

/// Record `licence` on the paper row of `doi` owned by `group` (the scope an
/// ingest wrote it in), through the operator's audited definer (255).
async fn set_licence(pool: &PgPool, doi: &str, group: Uuid, licence: &str) {
    let paper: Uuid =
        sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1 AND owner_group_id = $2")
            .bind(doi)
            .bind(group)
            .fetch_one(pool)
            .await
            .expect("the paper row of the ingest's scope");
    let licence = licence.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT epigraph_set_paper_licence($1, $2, 'test fixture')")
            .bind(paper)
            .bind(&licence)
            .execute(&mut *conn)
            .await
            .expect("set licence through the operator definer");
        (conn, ())
    })
    .await;
}

/// A PUBLIC paper row for `doi` with `licence`, before any ingest (the
/// operator records a licence first, then the paper is ingested publicly).
async fn public_paper_with_licence(pool: &PgPool, doi: &str, licence: &str) {
    PaperRepository::get_or_create(
        &mut pool.acquire().await.expect("acquire"),
        doi,
        Some(&format!("Paper {doi}")),
        None,
        epigraph_core::TenancyDecl::instance_wide(),
    )
    .await
    .expect("paper row");
    set_licence(pool, doi, Uuid::nil(), licence).await;
}

async fn publicize(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    ids: &[Uuid],
) -> Result<(), McpError> {
    publicize_claims(
        server,
        &Viewer::resolve(pool, agent).await.expect("viewer"),
        PublicizeClaimsParams {
            claim_ids: ids.iter().map(Uuid::to_string).collect(),
            reason: "publish the paper's reading".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&token(agent)),
    )
    .await
    .map(|_| ())
}

fn assert_lic05(err: &McpError, what: &str) {
    assert!(
        err.message.starts_with("LIC05: "),
        "{what}: the coded refusal reaches the caller: {err:?}"
    );
}

async fn publicized_events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = 'claim.publicized'")
        .fetch_one(pool)
        .await
        .expect("events")
}

/// Whether the unauthenticated, zero-membership reader (an unstamped
/// application session: what every public-only read runs as) sees `claim`.
async fn unauthenticated_reads(pool: &PgPool, claim: Uuid) -> bool {
    let app = fixture::downgraded_pool(pool, "epigraph_app").await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&app)
        .await
        .expect("unauthenticated read");
    n == 1
}

/// The defect. A team admin's `publicize_claims` of the paragraph claim of a
/// paper with no licence, or a licence that does not permit retention, is
/// refused LIC05 as the caller's refusal (INVALID_REQUEST); nothing changes,
/// not even the thesis named in the same call (all or nothing); no audit row
/// is written; the unauthenticated reader still cannot read the paragraph.
#[sqlx::test(migrations = "../../migrations")]
async fn a_closed_licence_paragraph_is_not_publicized(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "lic-alice").await;
    for (doi, licence) in [
        ("10.9999/lic-unset", None),
        ("10.9999/lic-noncommercial", Some("CC-BY-NC-4.0")),
        ("10.9999/lic-reserved", Some("All rights reserved")),
    ] {
        ingest(&pool, &server, alice, doi, VisibilityChoice::Private)
            .await
            .unwrap_or_else(|e| panic!("{doi}: a private ingest is unaffected: {e:?}"));
        if let Some(licence) = licence {
            set_licence(&pool, doi, home, licence).await;
        }
        let paragraph = claim_at(&pool, doi, 2).await;
        let thesis = claim_at(&pool, doi, 0).await;
        let err = publicize(&pool, &server, alice, &[thesis, paragraph])
            .await
            .expect_err("a closed paper's paragraph is not made public");
        assert_lic05(&err, doi);
        assert_eq!(
            err.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{doi}: a caller refusal, not an internal error: {err:?}"
        );
        assert_eq!(visibility_of(&pool, paragraph).await, "group", "{doi}");
        assert_eq!(
            visibility_of(&pool, thesis).await,
            "group",
            "{doi}: all or nothing"
        );
        assert!(
            !unauthenticated_reads(&pool, paragraph).await,
            "{doi}: the unauthenticated reader cannot read the paragraph"
        );
    }
    assert_eq!(
        publicized_events(&pool).await,
        0,
        "no publicize was recorded"
    );
}

/// The control: the same claim of a paper whose licence permits retention
/// (CC-BY) publicizes, and the unauthenticated reader then reads it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_licence_paragraph_publicizes(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "lic-open").await;
    let doi = "10.9999/lic-cc-by";
    ingest(&pool, &server, alice, doi, VisibilityChoice::Private)
        .await
        .expect("private ingest");
    set_licence(&pool, doi, home, "CC-BY-4.0").await;
    let paragraph = claim_at(&pool, doi, 2).await;
    assert!(
        !unauthenticated_reads(&pool, paragraph).await,
        "PREMISE: private"
    );
    publicize(&pool, &server, alice, &[paragraph])
        .await
        .expect("an open-licence paragraph publicizes");
    assert_eq!(visibility_of(&pool, paragraph).await, "public");
    assert!(unauthenticated_reads(&pool, paragraph).await);
}

/// A public-visibility ingest of a paper with no permitting licence is
/// refused LIC05, whole: no claim of it, and no paper row, is written. The
/// control: the same ingest of a CC-BY paper is written, its paragraph public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_ingest_of_a_closed_paper_is_refused(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (alice, _) = fixture::seed_human_operator(&pool, "lic-public").await;

    let closed = "10.9999/lic-public-closed";
    let err = ingest(&pool, &server, alice, closed, VisibilityChoice::Public)
        .await
        .expect_err("a public ingest of an unlicensed paper's paragraph is refused");
    assert_lic05(&err, closed);
    let written: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM claims WHERE content = $1) \
              + (SELECT count(*) FROM papers WHERE doi = $2)",
    )
    .bind(paragraph_of(closed))
    .bind(closed)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(written, 0, "nothing of the refused ingest is written");

    let open = "10.9999/lic-public-open";
    public_paper_with_licence(&pool, open, "CC-BY-4.0").await;
    ingest(&pool, &server, alice, open, VisibilityChoice::Public)
        .await
        .expect("control: a public ingest of a CC-BY paper is written");
    let paragraph = claim_at(&pool, open, 2).await;
    assert_eq!(visibility_of(&pool, paragraph).await, "public");
}

/// Only a closed paper's OWN paragraph claims are held back. Of a closed
/// paper's ingest, the thesis (0), the section (1) and the atom (3)
/// publicize; so do a level-2 claim no paper created (a workflow step's
/// shape) and a level-2 claim the closed paper's ingest only converged on
/// (`created_claim = false`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_converged_paragraph_and_the_other_levels_publicize(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "lic-levels").await;
    let doi = "10.9999/lic-levels-closed";
    ingest(&pool, &server, alice, doi, VisibilityChoice::Private)
        .await
        .expect("private ingest");
    for level in [0, 1, 3] {
        let claim = claim_at(&pool, doi, level).await;
        publicize(&pool, &server, alice, &[claim])
            .await
            .unwrap_or_else(|e| panic!("level {level} publicizes: {e:?}"));
        assert_eq!(visibility_of(&pool, claim).await, "public", "level {level}");
    }

    // A level-2 claim with no ingest record (as a workflow step writes it).
    let step = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, 'a workflow step at level 2', sha256(convert_to($1::text, 'UTF8')), 0.7, \
                 $2, true, 'group', $3, '{\"level\": 2}')",
    )
    .bind(step)
    .bind(alice)
    .bind(home)
    .execute(&pool)
    .await
    .expect("seed a level-2 non-paper claim");
    publicize(&pool, &server, alice, &[step])
        .await
        .expect("a level-2 claim no paper created publicizes");

    // A level-2 claim a closed paper's ingest only CONVERGED on: its record
    // says `created_claim = false` (the walk's shape for a claim it found),
    // so the paragraph is someone else's statement, not the paper's text.
    let converged = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, 'a paragraph another source stated first', \
                 sha256(convert_to($1::text, 'UTF8')), 0.7, $2, true, 'group', $3, \
                 '{\"level\": 2}')",
    )
    .bind(converged)
    .bind(alice)
    .bind(home)
    .execute(&pool)
    .await
    .expect("seed the converged claim");
    let closed_paper: Uuid =
        sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1 AND owner_group_id = $2")
            .bind(doi)
            .bind(home)
            .fetch_one(&pool)
            .await
            .expect("the closed paper");
    // Hand-written, as a record from before migration 399 would be: it admits
    // the record's keys only to the record writer's declaration.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::INGEST_RECORD_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the ingest record's writer");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'paper', $2, 'claim', 'ingested_claim', $3)",
    )
    .bind(closed_paper)
    .bind(converged)
    .bind(
        serde_json::json!({"ingested_by": alice.to_string(), "created_claim": false,
                             "tool": "ingest_document"}),
    )
    .execute(&mut *tx)
    .await
    .expect("the converging record");
    tx.commit().await.expect("commit");
    publicize(&pool, &server, alice, &[converged])
        .await
        .expect("a paragraph the closed paper only converged on publicizes");
    assert_eq!(visibility_of(&pool, converged).await, "public");
}

/// The paragraph claim shared into a team keeps the rule: the team's admin,
/// who is not a member of the home group whose paper row created it, is
/// refused too. The publicize definer's UPDATE fires the guard as the
/// definer's owner (242), so the guard reads the home group's record and
/// paper row although the admin's own session could read neither.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_paragraph_is_refused_to_the_teams_admin(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (alice, _) = fixture::seed_human_operator(&pool, "lic-sharer").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "lic-team-admin").await;
    let team = Uuid::new_v4();
    let key: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'lic team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(&key)
    .execute(&pool)
    .await
    .expect("seed team");
    for (agent, role) in [(alice, "writer"), (eve, "admin")] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(team)
        .bind(agent)
        .bind(role)
        .execute(&pool)
        .await
        .expect("seed membership");
    }
    let doi = "10.9999/lic-shared";
    ingest(&pool, &server, alice, doi, VisibilityChoice::Private)
        .await
        .expect("private ingest");
    let paragraph = claim_at(&pool, doi, 2).await;
    share_claims_with_team(
        &server,
        &Viewer::resolve(&pool, alice).await.expect("viewer"),
        ShareClaimsWithTeamParams {
            claim_ids: vec![paragraph.to_string()],
            group_id: team.to_string(),
            reason: "read it together".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&token(alice)),
    )
    .await
    .expect("shared into the team");
    let err = publicize(&pool, &server, eve, &[paragraph])
        .await
        .expect_err("the team admin cannot publish the paragraph either");
    assert_lic05(&err, "team admin");
    assert_eq!(visibility_of(&pool, paragraph).await, "group");
}

/// The creating record of `claim`, read on the superuser pool.
async fn creating_record_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE target_id = $1 AND relationship = 'ingested_claim' \
            AND (properties ->> 'created_claim') = 'true'",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the creating record")
}

/// Review finding (the bypass in two ordinary calls): the writer retracts the
/// paragraph's creating record (`delete_edge`, or `patch_edge` with
/// `valid_to`), then publicizes. The retraction itself is the writer's to make
/// and succeeds, but the record still says where the paragraph came from, so
/// the publicize is still refused LIC05 and the unauthenticated reader still
/// cannot read it. Rewriting the record's `created_claim` is refused outright
/// (a reserved edge property).
#[sqlx::test(migrations = "../../migrations")]
async fn retracting_the_creating_record_does_not_unblock_the_publicize(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (alice, _) = fixture::seed_human_operator(&pool, "lic-retract").await;
    for (doi, via_patch) in [
        ("10.9999/lic-retract-delete", false),
        ("10.9999/lic-retract-patch", true),
    ] {
        ingest(&pool, &server, alice, doi, VisibilityChoice::Private)
            .await
            .expect("private ingest");
        let paragraph = claim_at(&pool, doi, 2).await;
        let record = creating_record_of(&pool, paragraph).await;
        let viewer = Viewer::resolve(&pool, alice).await.expect("viewer");

        let rewrite = do_patch_edge(
            &server,
            &viewer,
            PatchEdgeParams {
                edge_id: record.to_string(),
                valid_to: None,
                properties: Some(serde_json::json!({"created_claim": false})),
            },
            Some(&token(alice)),
        )
        .await
        .expect_err("the record's created_claim is not the caller's to rewrite");
        assert!(
            rewrite.message.contains("created_claim"),
            "{doi}: refused as a reserved key: {rewrite:?}"
        );

        assert_lic05(
            &publicize(&pool, &server, alice, &[paragraph])
                .await
                .expect_err("PREMISE: refused while the record is in force"),
            doi,
        );

        if via_patch {
            do_patch_edge(
                &server,
                &viewer,
                PatchEdgeParams {
                    edge_id: record.to_string(),
                    valid_to: Some("now".to_string()),
                    properties: None,
                },
                Some(&token(alice)),
            )
            .await
            .expect("the writer retires its own record");
        } else {
            do_delete_edge(
                &server,
                &viewer,
                DeleteEdgeParams {
                    edge_id: record.to_string(),
                },
                Some(&token(alice)),
            )
            .await
            .expect("the writer retracts its own record");
        }
        let in_force: bool = sqlx::query_scalar(
            "SELECT valid_to IS NULL OR valid_to > now() FROM edges WHERE id = $1",
        )
        .bind(record)
        .fetch_one(&pool)
        .await
        .expect("the record");
        assert!(!in_force, "{doi}: PREMISE: the record is out of force");

        let err = publicize(&pool, &server, alice, &[paragraph])
            .await
            .expect_err("a retracted creating record still holds the paragraph back");
        assert_lic05(&err, doi);
        assert_eq!(visibility_of(&pool, paragraph).await, "group", "{doi}");
        assert!(
            !unauthenticated_reads(&pool, paragraph).await,
            "{doi}: the unauthenticated reader still cannot read the paragraph"
        );
    }
}
