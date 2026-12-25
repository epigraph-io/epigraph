//! A whole `--pr-ingest` run against the REAL API router with packet
//! signatures required (backlog 7d9e60c6).
//!
//! The stub tests in `tests.rs` pin what `run_pr_ingest` sends. These pin that
//! the server takes it: the router is served over HTTP as `bin/server.rs`
//! builds it (bearer tokens, the application role `epigraph_app`, the API edge
//! signer) with `require_packet_signatures` on, on a `#[sqlx::test]` database
//! migrated from empty with the operator binding armed. The identities are set up as
//! `docs/tenancy.md` has an operator do it: the caller is the agent of a
//! service client allowed to write for one human ("Non-interactive service
//! filer") and a writer of that human's one team, and every agent the run
//! writes as (repo root, orchestrator, git authors) is linked to that human.

use std::collections::BTreeSet;
use std::sync::Arc;

use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;

use super::*;
use crate::viewer_fixture as fixture;

/// The author `ScratchRepo` commits as, and the author of the commit [`seed`]
/// adds.
const FIRST_AUTHOR: &str = "probe@example.com";
const SECOND_AUTHOR: &str = "second@example.com";

struct Fx {
    repo: ScratchRepo,
    /// The service client the API token is for, and its agent, which authors
    /// nothing in the run.
    client: Uuid,
    caller: Uuid,
    /// The human's team, where every node of the run belongs.
    team: Uuid,
    repo_root: Uuid,
    orchestrator: Uuid,
    first_author: Uuid,
    second_author: Uuid,
    /// A claim the PR body says the PR resolves.
    resolved: Uuid,
}

async fn link(pool: &PgPool, agent: Uuid, human: Uuid) {
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(human)
        .execute(pool)
        .await
        .expect("link the agent to the human");
}

/// Register the public key of `signer` and link the agent to `human`.
async fn linked_signer(pool: &PgPool, signer: &AgentSigner, name: &str, human: Uuid) -> Uuid {
    let agent = epigraph_core::Agent::new(signer.public_key(), Some(name.to_string()));
    let id: Uuid = AgentRepository::create(pool, &agent)
        .await
        .expect("register the agent")
        .id
        .into();
    link(pool, id, human).await;
    id
}

async fn seed(pool: &PgPool) -> Fx {
    let (human, _) = fixture::seed_human_operator(pool, "human").await;
    let team = fixture::verb_team_group(pool, "history", human).await;
    let (caller, _) = fixture::seed_agent_with_group(pool, "ingester").await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ('ingester', 'ingester', 'service', ARRAY['claims:write'], 'active', $1, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(caller)
    .fetch_one(pool)
    .await
    .expect("the service client");
    sqlx::query("SELECT * FROM epigraph_allow_author_binding_client($1, $2, 'test')")
        .bind(client)
        .bind(human)
        .execute(pool)
        .await
        .expect("allow the service client");
    fixture::verb_team_group_add(pool, team, caller, "writer").await;
    let keys = test_keys();
    let repo_root = linked_signer(pool, &keys.repo_root(), "repo root", human).await;
    let orchestrator =
        linked_signer(pool, &test_orchestrator_signer(), "orchestrator", human).await;
    let first_author = linked_signer(pool, &keys.author(FIRST_AUTHOR), "first", human).await;
    let second_author = linked_signer(pool, &keys.author(SECOND_AUTHOR), "second", human).await;
    let resolved = fixture::seed_group_claim(pool, human, team, "an open backlog item").await;
    sqlx::query("SELECT * FROM epigraph_arm_operator_binding()")
        .execute(pool)
        .await
        .expect("arm the operator binding");

    // A third commit by another author, with every protocol section, so the
    // range covers a packet with evidence and one without.
    let repo = ScratchRepo::new();
    std::fs::write(repo.0.join("c.txt"), "c").unwrap();
    repo.git(&["add", "c.txt"]);
    repo.git(&[
        "commit",
        "-q",
        "--author",
        &format!("Second Author <{SECOND_AUTHOR}>"),
        "-m",
        "feat(cli): third change\n\n**Evidence:**\n- a measured 0.1 + 0.2\n\n\
         **Reasoning:**\n- naïve text, beyond ASCII\n\n**Verification:**\n- cargo test",
    ]);

    Fx {
        repo,
        client,
        caller,
        team,
        repo_root,
        orchestrator,
        first_author,
        second_author,
        resolved,
    }
}

impl Fx {
    /// The arguments of a run for the last two of the three commits.
    fn args(&self, endpoint: String, token: String) -> Args {
        Args {
            token: Some(token),
            rev_range: Some("HEAD~2..HEAD".into()),
            pr_body: Some(format!("Resolves claim {}.", self.resolved)),
            ..pr_ingest_args(&self.repo, endpoint, self.orchestrator)
        }
    }

    fn sha(&self, rev: &str) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&self.repo.0)
            .args(["rev-parse", rev])
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git rev-parse {rev}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }
}

/// Serve the router with signatures required, as a server process that has
/// just started; returns its address and a token of the service client.
async fn serve(pool: &PgPool, fx: &Fx) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = AgentSigner::generate();
    let signer_id = edge_signer::resolve_signer_agent(pool, &signer)
        .await
        .expect("resolve the API signer agent");
    let config = ApiConfig {
        require_packet_signatures: true,
        ..ApiConfig::default()
    };
    let mut state = AppState::with_db(raw, config)
        .with_edge_signer(Some(Arc::new(ApiEdgeSigner::new(signer, signer_id))));
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let (token, _) = state
        .jwt_config
        .issue_access_token(
            fx.client,
            ["claims:read", "claims:write", "edges:write", "agents:write"]
                .map(String::from)
                .to_vec(),
            "service",
            None,
            Some(fx.caller),
            chrono::Duration::minutes(30),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("mint");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (endpoint, token)
}

/// `(id, author, commit hash)` of the claims labelled `node:<kind>`.
async fn nodes(pool: &PgPool, kind: &str) -> Vec<(Uuid, Uuid, Option<String>)> {
    sqlx::query_as(
        "SELECT id, agent_id, properties->>'commit_hash' FROM claims \
         WHERE labels @> ARRAY['source:git-history', 'node:' || $1, 'repo:epigraph-io/epigraph']",
    )
    .bind(kind)
    .fetch_all(pool)
    .await
    .expect("read the nodes")
}

/// Every row of the tables a run writes to, whole, so that a second run that
/// adds, removes or changes one shows.
async fn graph(pool: &PgPool) -> Vec<(&'static str, BTreeSet<String>)> {
    let mut tables = Vec::new();
    for table in [
        "agents",
        "claims",
        "evidence",
        "reasoning_traces",
        "edges",
        "submit_idempotency_records",
    ] {
        let rows: Vec<String> = sqlx::query_scalar(&format!("SELECT t::text FROM {table} t"))
            .fetch_all(pool)
            .await
            .unwrap_or_else(|e| panic!("read {table}: {e}"));
        tables.push((table, rows.into_iter().collect()));
    }
    tables
}

/// The recorded criterion of 7d9e60c6: a full run completes with signatures
/// required, and running it again, against a server that has restarted, changes
/// no row of the graph.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pr_ingest_completes_with_signatures_required_and_repeats_as_a_no_op(pool: PgPool) {
    let fx = seed(&pool).await;

    let (endpoint, token) = serve(&pool, &fx).await;
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the run completes with signatures required");

    let repo = nodes(&pool, "repo").await;
    assert_eq!(repo.len(), 1, "one repository node: {repo:?}");
    assert_eq!(repo[0].1, fx.repo_root);
    let pr = nodes(&pool, "pr").await;
    assert_eq!(pr.len(), 1, "one PR node: {pr:?}");
    assert_eq!(pr[0].1, fx.orchestrator);
    let commits = nodes(&pool, "commit").await;
    assert_eq!(commits.len(), 2, "one node per commit: {commits:?}");
    let landed: BTreeSet<(Uuid, Option<String>)> =
        commits.iter().map(|(_, a, h)| (*a, h.clone())).collect();
    assert_eq!(
        landed,
        BTreeSet::from([
            (fx.first_author, Some(fx.sha("HEAD~1"))),
            (fx.second_author, Some(fx.sha("HEAD"))),
        ]),
        "each commit of the range, by its own author"
    );

    let owners: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT owner_group_id FROM claims WHERE labels @> ARRAY['source:git-history']",
    )
    .fetch_all(&pool)
    .await
    .expect("read the owners");
    assert_eq!(owners, vec![fx.team], "every node belongs to the team");

    let (repo_id, pr_id) = (repo[0].0, pr[0].0);
    let edges: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT source_id, target_id, relationship FROM edges \
         WHERE properties->>'source' = 'git-history'",
    )
    .fetch_all(&pool)
    .await
    .expect("read the edges");
    let mut expected = BTreeSet::from([
        (repo_id, pr_id, "decomposes_to".to_string()),
        (fx.resolved, pr_id, "RESOLVED_BY".to_string()),
    ]);
    expected.extend(
        commits
            .iter()
            .map(|(id, ..)| (pr_id, *id, "decomposes_to".to_string())),
    );
    assert_eq!(edges.len(), expected.len(), "no edge twice: {edges:?}");
    assert_eq!(edges.into_iter().collect::<BTreeSet<_>>(), expected);

    // A new state and router: nothing the first server held in memory. The
    // snapshot is taken once it runs, because it registers its own signer.
    let (endpoint, token) = serve(&pool, &fx).await;
    let before = graph(&pool).await;
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the second run completes");
    for ((table, before), (_, after)) in before.iter().zip(&graph(&pool).await) {
        let changed: Vec<&String> = before.symmetric_difference(after).collect();
        assert!(
            changed.is_empty(),
            "the second run changed {table}: {changed:?}"
        );
    }
}

/// The control: the same run without the orchestrator's key is refused at the
/// PR node for its signature, so the run above passed a server that enforces
/// them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pr_ingest_without_the_orchestrator_key_stops_at_the_unsigned_pr_node(pool: PgPool) {
    let fx = seed(&pool).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = Args {
        orchestrator_key_file: None,
        ..fx.args(endpoint, token)
    };
    let err = run_pr_ingest(&args)
        .await
        .expect_err("an unsigned PR node is refused");
    assert!(
        err.contains("401") && err.contains("SignatureError"),
        "refused for its signature: {err}"
    );
    assert_eq!(nodes(&pool, "repo").await.len(), 1);
    assert_eq!(nodes(&pool, "pr").await, vec![]);
    assert_eq!(nodes(&pool, "commit").await, vec![]);
}

/// Backlog 010b9007: a commit cites the claims its `Refs:` line names, and only
/// those the caller may read. An id of another group's private claim, whole or
/// short, is left out as an id of nothing is; the run completes, and a second
/// one adds nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refs_line_cites_only_claims_the_caller_may_read(pool: PgPool) {
    let fx = seed(&pool).await;
    let (stranger, strangers) = fixture::seed_human_operator(&pool, "stranger").await;
    let hidden = fixture::seed_group_claim(&pool, stranger, strangers, "theirs").await;
    let hidden_too = fixture::seed_group_claim(&pool, stranger, strangers, "theirs too").await;
    let public = fixture::seed_public_claim(&pool, stranger, "a public ruling").await;
    let short = |id: Uuid| id.to_string()[..8].to_string();
    std::fs::write(fx.repo.0.join("d.txt"), "d").unwrap();
    fx.repo.git(&["add", "d.txt"]);
    fx.repo.git(&[
        "commit",
        "-q",
        "--author",
        &format!("Second Author <{SECOND_AUTHOR}>"),
        "-m",
        &format!(
            "fix(cli): fourth change\n\nRefs: backlog {}, {public}, {hidden}, {}, {}, #12\n\n\
             Co-Authored-By: Someone <someone@example.com>",
            short(fx.resolved),
            short(hidden_too),
            Uuid::new_v4(),
        ),
    ]);

    let cites = |pool: PgPool| async move {
        sqlx::query_as::<_, (Uuid, Uuid)>(
            "SELECT source_id, target_id FROM edges WHERE relationship = 'cites'",
        )
        .fetch_all(&pool)
        .await
        .expect("read the cites edges")
    };
    let (endpoint, token) = serve(&pool, &fx).await;
    for run in ["first", "second"] {
        let args = Args {
            rev_range: Some("HEAD~1..HEAD".into()),
            pr_body: None,
            ..fx.args(endpoint.clone(), token.clone())
        };
        run_pr_ingest(&args)
            .await
            .unwrap_or_else(|e| panic!("the {run} run completes: {e}"));
        let commits = nodes(&pool, "commit").await;
        assert_eq!(commits.len(), 1, "{run}: {commits:?}");
        let commit = commits[0].0;
        let edges = cites(pool.clone()).await;
        assert_eq!(edges.len(), 2, "{run}: no edge twice: {edges:?}");
        assert_eq!(
            edges.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([(commit, fx.resolved), (commit, public)]),
            "{run}"
        );
    }
}
