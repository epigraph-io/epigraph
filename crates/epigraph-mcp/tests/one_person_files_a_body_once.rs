//! One person's filing of one body on one public claim is one observation,
//! whoever owns the rows at that moment (backlog burndown E-11, row 64c).
//!
//! On a public claim of a team, a non-owner's evidence is owned by its own
//! group and a team writer's by the team, so the same person's second filing
//! can have another owner than the first: it joined the team, it left it, or
//! its human operator filed the text the agent already had. Every call here is
//! `update_with_evidence` on the application role, and every belief is a number
//! worked out by hand:
//!
//! * strength 0.9 at the assessment weight 0.6 is the mass 0.54 for true, so
//!   ONE filing gives BetP = 0.54 + 0.46 / 2 = 0.77;
//! * `n` independent filings leave 0.46^n undecided: BetP = 1 - 0.46^n / 2,
//!   which is 0.8942 for two.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::update_with_evidence;
use epigraph_mcp::types::UpdateWithEvidenceParams;
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

const ONE: f64 = 0.77;
const TWO: f64 = 0.8942;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
    let weight = epigraph_engine::calibration::agent_assessment_weight();
    assert!((weight - 0.6).abs() < 1e-12, "CALIBRATION: {weight}");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    build_scoped_test_server(fixture::downgraded_pool(pool, "epigraph_app").await, scoped)
}

/// A team, and a public claim it owns whose author files nothing here.
async fn team_with_public_claim(pool: &PgPool) -> (Uuid, Uuid) {
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'e11 team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .execute(pool)
    .await
    .expect("seed team");
    let (author, _) = fixture::seed_agent_with_group(pool, "e11-author").await;
    let claim = Uuid::new_v4();
    // Truth 0.5: the seed of an untouched claim is vacuous, so only the filings
    // below count.
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         VALUES ($1, 'e11 claim ' || $1::text, $2, 0.5, $3, 'public', $4)",
    )
    .bind(claim)
    .bind(claim.as_bytes().repeat(2))
    .bind(author)
    .bind(team)
    .execute(pool)
    .await
    .expect("seed claim");
    (team, claim)
}

async fn join(pool: &PgPool, team: Uuid, agent: Uuid) {
    let back = sqlx::query(
        "UPDATE group_memberships SET revoked_at = NULL WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(agent)
    .execute(pool)
    .await
    .expect("rejoin")
    .rows_affected();
    if back == 0 {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(team)
        .bind(agent)
        .execute(pool)
        .await
        .expect("join");
    }
}

async fn leave(pool: &PgPool, team: Uuid, agent: Uuid) {
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(agent)
    .execute(pool)
    .await
    .expect("leave");
}

/// `agent` files `body`; whether it landed. A refusal is the duplicate one.
async fn file(
    server: &EpiGraphMcpFull,
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
    body: &str,
) -> bool {
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve");
    let auth = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: epigraph_auth::ClientType::Service,
        scopes: vec!["claims:write".to_string(), "evidence:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let params = UpdateWithEvidenceParams {
        submission_id: None,
        claim_id: claim.to_string(),
        canonical_name: None,
        step_index: None,
        evidence_data: body.to_string(),
        evidence_type: "empirical".into(),
        supports: true,
        strength: 0.9,
        source_url: None,
        labels: vec![],
    };
    match update_with_evidence(server, &viewer, params, Some(&auth)).await {
        Ok(_) => true,
        Err(e) => {
            assert!(
                e.message.contains("already holds this evidence"),
                "only a repeat is refused here: {e:?}"
            );
            false
        }
    }
}

async fn betp(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the cache")
        .expect("a filing filled the cache")
}

async fn assert_betp(pool: &PgPool, claim: Uuid, want: f64, what: &str) {
    let got = betp(pool, claim).await;
    assert!((got - want).abs() < 1e-9, "{what}: BetP {got}, not {want}");
}

/// The owners of the claim's evidence rows, `true` for a writer-owned one.
async fn writer_owned(pool: &PgPool, claim: Uuid) -> Vec<bool> {
    sqlx::query_scalar("SELECT writer_owned FROM evidence WHERE claim_id = $1 ORDER BY created_at")
        .bind(claim)
        .fetch_all(pool)
        .await
        .expect("evidence rows")
}

/// A withdrawn entry still says who filed the team's row: leaving the team does
/// not bring back, under the writer's own name, evidence that was taken out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawn_text_does_not_come_back_under_another_owner(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (team, claim) = team_with_public_claim(&pool).await;
    let (writer, _) = fixture::seed_agent_with_group(&pool, "e11-withdraws").await;
    join(&pool, team, writer).await;
    assert!(file(&server, &pool, writer, claim, "the reading was 7").await);
    let withdrawn = sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = 'fixture' \
          WHERE claim_id = $1 AND evidence_id IS NOT NULL",
    )
    .bind(claim)
    .bind(writer)
    .execute(&pool)
    .await
    .expect("withdraw the entry")
    .rows_affected();
    assert_eq!(withdrawn, 1, "CALIBRATION: one filing, one entry");

    leave(&pool, team, writer).await;
    assert!(
        !file(&server, &pool, writer, claim, "the reading was 7").await,
        "the same person's same text, withdrawn"
    );
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("live entries");
    assert_eq!(live, 0, "nothing counts on the claim");
}

#[sqlx::test(migrations = "../../migrations")]
async fn joining_or_leaving_the_team_does_not_make_the_same_text_new_evidence(pool: PgPool) {
    let server = app_role_server(&pool).await;
    for joins in [true, false] {
        let (team, claim) = team_with_public_claim(&pool).await;
        let (writer, _) = fixture::seed_agent_with_group(&pool, "e11-writer").await;
        if !joins {
            join(&pool, team, writer).await;
        }
        assert!(file(&server, &pool, writer, claim, "the reading was 7").await);
        assert_eq!(
            writer_owned(&pool, claim).await,
            [joins],
            "CALIBRATION: a non-owner's row is its own, a team writer's the team's"
        );
        assert_betp(&pool, claim, ONE, "one filing").await;
        if joins {
            join(&pool, team, writer).await;
        } else {
            leave(&pool, team, writer).await;
        }
        for _ in 0..2 {
            assert!(
                !file(&server, &pool, writer, claim, "the reading was 7").await,
                "joins {joins}: the same person's same text is a repeat"
            );
            assert_betp(&pool, claim, ONE, "one text, one observation").await;
        }
        assert!(file(&server, &pool, writer, claim, "a second reading was 8").await);
        assert_betp(&pool, claim, TWO, "CONTROL: another text counts").await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_human_and_its_agent_file_one_text_once_and_two_people_file_it_twice(pool: PgPool) {
    let server = app_role_server(&pool).await;
    for agent_first in [true, false] {
        let (team, claim) = team_with_public_claim(&pool).await;
        let (human, _) = fixture::seed_human_operator(&pool, "e11-human").await;
        let (agent, _) = fixture::seed_agent_with_group(&pool, "e11-agent").await;
        epigraph_db::AgentRepository::link_operator(
            &mut pool.acquire().await.expect("acquire"),
            agent,
            human,
        )
        .await
        .expect("live link");
        // The agent files as a non-owner: its human is not a writer of the team
        // while it does.
        if agent_first {
            assert!(file(&server, &pool, agent, claim, "both saw it").await);
            join(&pool, team, human).await;
        } else {
            join(&pool, team, human).await;
            assert!(file(&server, &pool, human, claim, "both saw it").await);
            leave(&pool, team, human).await;
        }
        assert_eq!(writer_owned(&pool, claim).await, [agent_first]);
        assert_betp(&pool, claim, ONE, "one filing").await;
        let second = if agent_first { human } else { agent };
        assert!(
            !file(&server, &pool, second, claim, "both saw it").await,
            "agent first {agent_first}: one person's text is a repeat"
        );
        assert_betp(&pool, claim, ONE, "one person, one observation").await;

        // Somebody else's identical text is another observation.
        let (stranger, _) = fixture::seed_agent_with_group(&pool, "e11-stranger").await;
        assert!(file(&server, &pool, stranger, claim, "both saw it").await);
        assert_betp(&pool, claim, TWO, "two people").await;
    }
}

/// Filings, joins and leaves in random order (fixed seeds): the belief is that
/// of the set of (person, text) pairs filed, computed afresh from that set.
#[sqlx::test(migrations = "../../migrations")]
async fn any_order_of_filings_joins_and_leaves_gives_the_belief_of_what_was_filed(pool: PgPool) {
    let server = app_role_server(&pool).await;
    for seed in [3_u64, 17, 2026] {
        let (team, claim) = team_with_public_claim(&pool).await;
        let (mover, _) = fixture::seed_agent_with_group(&pool, "e11-mover").await;
        let (other, _) = fixture::seed_agent_with_group(&pool, "e11-other").await;
        let mut x = seed;
        let mut next = |n: u64| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) % n
        };
        let mut filed = BTreeSet::new();
        for step in 0..16 {
            match next(4) {
                0 => join(&pool, team, mover).await,
                1 => leave(&pool, team, mover).await,
                _ => {
                    let who = if next(3) == 0 { other } else { mover };
                    let text = format!("reading {}", next(2));
                    let landed = file(&server, &pool, who, claim, &text).await;
                    assert_eq!(landed, filed.insert((who, text)), "seed {seed} step {step}");
                    let n = i32::try_from(filed.len()).expect("small");
                    let want = 1.0 - 0.46_f64.powi(n) / 2.0;
                    assert_betp(&pool, claim, want, &format!("seed {seed} step {step}")).await;
                }
            }
        }
        assert!(filed.len() > 1, "CALIBRATION: seed {seed} filed {filed:?}");
    }
}
