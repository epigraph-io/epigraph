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
use epigraph_db::{
    AgentRepository, ClaimRepository, ScopedPool, SessionGucMode, SupersedeActor, SupersedeTool,
};
use sqlx::PgPool;

use super::*;
use crate::viewer_fixture as fixture;

/// The author `ScratchRepo` commits as, and the author of the commit [`seed`]
/// adds.
const FIRST_AUTHOR: &str = "probe@example.com";
const SECOND_AUTHOR: &str = "second@example.com";

struct Fx {
    repo: ScratchRepo,
    human: Uuid,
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

async fn arm(pool: &PgPool) {
    sqlx::query("SELECT * FROM epigraph_arm_operator_binding()")
        .execute(pool)
        .await
        .expect("arm the operator binding");
}

async fn seed(pool: &PgPool) -> Fx {
    let fx = seed_unarmed(pool).await;
    arm(pool).await;
    fx
}

async fn seed_unarmed(pool: &PgPool) -> Fx {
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
        human,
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

    /// Add a commit by `email` on top of the seeded three.
    fn commit_by(&self, email: &str) {
        std::fs::write(self.repo.0.join(email), "x").unwrap();
        self.repo.git(&["add", email]);
        self.repo.git(&[
            "commit",
            "-q",
            "--author",
            &format!("Another Author <{email}>"),
            "-m",
            &format!("feat(cli): change by {email}"),
        ]);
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
        .with_dev_jwt_fallback()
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

/// Assert that `args` is refused before anything is written, and return why.
async fn refused_unwritten(pool: &PgPool, args: &Args) -> String {
    let before = graph(pool).await;
    let err = run_pr_ingest(args).await.expect_err("the run is refused");
    assert!(err.contains("nothing was written"), "{err}");
    assert!(graph(pool).await == before, "the refused run wrote: {err}");
    // A caller may keep the refusal in a log.
    assert!(!err.contains('@'), "{err}");
    err
}

/// How a message names the agent of the git author `email`.
fn key_of(email: &str) -> String {
    format!(
        "public_key {}",
        hex::encode(test_keys().author(email).public_key())
    )
}

const UNLINKED_AUTHOR: &str = "unlinked@example.com";
const UNKNOWN_AUTHOR: &str = "unknown@example.com";

impl Fx {
    /// Add a commit by `name <email>` with the header `header`.
    fn commit_as(&self, name: &str, email: &str, header: &str) {
        self.repo.git(&[
            "commit",
            "-q",
            "--allow-empty",
            "--author",
            &format!("{name} <{email}>"),
            "-m",
            header,
        ]);
    }
}

/// Register the agent of the git author `email`, linked to nobody.
async fn registered_author(pool: &PgPool, email: &str) -> Uuid {
    AgentRepository::create(
        pool,
        &epigraph_core::Agent::new(test_keys().author(email).public_key(), None),
    )
    .await
    .expect("register the agent")
    .id
    .into()
}

/// `(author, content, git_author)` of the commit claim of `sha`.
async fn commit_claim(pool: &PgPool, sha: &str) -> (Uuid, String, Option<serde_json::Value>) {
    sqlx::query_as(
        "SELECT agent_id, content, properties->'git_author' FROM claims \
         WHERE labels @> ARRAY['node:commit'] AND properties->>'commit_hash' = $1",
    )
    .bind(sha)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("the claim of {sha}: {e}"))
}

/// The git author an outside commit's claim carries.
fn git_author(name: Option<&str>, email: &str) -> Option<serde_json::Value> {
    Some(serde_json::json!({
        "name": name,
        "key": hex::encode(test_keys().author(email).public_key()),
    }))
}

/// Assert that no row of any table holds one of `emails`.
async fn assert_no_email(pool: &PgPool, emails: &[&str]) {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT format('%I.%I', n.nspname, c.relname) FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema')",
    )
    .fetch_all(pool)
    .await
    .expect("list the tables");
    assert!(
        ["public.claims", "public.agents", "public.events"]
            .iter()
            .all(|t| tables.iter().any(|x| x == t)),
        "CALIBRATION: the tables a run writes are listed: {tables:?}"
    );
    for table in tables {
        let texts: Vec<String> = sqlx::query_scalar(&format!("SELECT t::text FROM {table} t"))
            .fetch_all(pool)
            .await
            .unwrap_or_else(|e| panic!("read {table}: {e}"));
        for row in texts {
            for email in emails {
                assert!(!row.contains(email), "{table} holds {email}: {row}");
            }
        }
    }
}

/// The recorded criterion of 95e46610: commits by outside contributors do not
/// stop a PR. Those of an author the server does not know, and of one whose
/// agent is linked to nobody, are written as the system agent with the git
/// author as a property; the other commits keep their own authors. No agent is
/// registered, and no outside email is stored anywhere. Repeating the run
/// changes nothing, not even once one of the two has been linked.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outside_contributors_commits_are_credited_to_the_system_agent(pool: PgPool) {
    let fx = seed(&pool).await;
    fx.commit_as("Una Linked", UNLINKED_AUTHOR, "feat(cli): one change");
    fx.commit_as("Una Known", UNKNOWN_AUTHOR, "fix(cli): another change");
    let unlinked = registered_author(&pool, UNLINKED_AUTHOR).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = Args {
        rev_range: Some("HEAD~4..HEAD".into()),
        ..fx.args(endpoint, token)
    };
    let agents = |pool: PgPool| async move {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM agents ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("read the agents")
    };
    let registered = agents(pool.clone()).await;

    run_pr_ingest(&args).await.expect("the run completes");

    assert_eq!(nodes(&pool, "commit").await.len(), 4);
    for (rev, author) in [("HEAD~3", fx.first_author), ("HEAD~2", fx.second_author)] {
        let (agent, content, by) = commit_claim(&pool, &fx.sha(rev)).await;
        assert_eq!((agent, by), (author, None), "{rev}: {content}");
        assert!(!content.contains("(commit "), "{rev}: {content}");
    }
    for (rev, name, email) in [
        ("HEAD~1", "Una Linked", UNLINKED_AUTHOR),
        ("HEAD", "Una Known", UNKNOWN_AUTHOR),
    ] {
        let sha = fx.sha(rev);
        let (agent, content, by) = commit_claim(&pool, &sha).await;
        assert_eq!(agent, fx.repo_root, "{rev}: {content}");
        assert_eq!(by, git_author(Some(name), email), "{rev}");
        assert!(
            content.ends_with(&format!(" (commit {})", &sha[..12])),
            "{rev}: {content}"
        );
    }
    let owners: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT owner_group_id FROM claims WHERE labels @> ARRAY['node:commit']",
    )
    .fetch_all(&pool)
    .await
    .expect("read the owners");
    assert_eq!(owners, vec![fx.team], "every commit belongs to the team");
    assert_eq!(agents(pool.clone()).await, registered, "no agent was made");

    assert_no_email(&pool, &[UNLINKED_AUTHOR, UNKNOWN_AUTHOR]).await;

    let before = graph(&pool).await;
    run_pr_ingest(&args).await.expect("the repeat succeeds");
    assert!(graph(&pool).await == before, "the repeat changed the graph");
    link(&pool, unlinked, fx.human).await;
    let before = graph(&pool).await;
    run_pr_ingest(&args)
        .await
        .expect("the repeat succeeds once the author is linked");
    assert!(
        graph(&pool).await == before,
        "a commit keeps the credit it was written with"
    );
}

/// Two contributors who write the same header keep a claim each, with its own
/// author; a name that is an email address is not stored.
#[sqlx::test(migrations = "../../migrations")]
async fn outside_commits_with_one_header_keep_a_claim_and_an_author_each(pool: PgPool) {
    let fx = seed(&pool).await;
    let header = "docs(readme): fix a typo";
    fx.commit_as("Ada Example", "ada@example.com", header);
    fx.commit_as("bob@example.com", "bob@example.com", header);
    let (endpoint, token) = serve(&pool, &fx).await;
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the run completes");

    let ada = commit_claim(&pool, &fx.sha("HEAD~1")).await;
    let bob = commit_claim(&pool, &fx.sha("HEAD")).await;
    assert_eq!((ada.0, bob.0), (fx.repo_root, fx.repo_root));
    assert_eq!(ada.2, git_author(Some("Ada Example"), "ada@example.com"));
    assert_eq!(bob.2, git_author(None, "bob@example.com"));
    assert_no_email(&pool, &["ada@example.com", "bob@example.com"]).await;
}

/// An outside contributor's address in the text of a commit or of the PR is not
/// stored either. A sign-off right after the last bullet is part of that bullet,
/// and one in a paragraph with other text is part of the section.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outside_contributors_address_in_a_message_is_not_stored(pool: PgPool) {
    let fx = seed(&pool).await;
    fx.commit_as(
        "Ada Example",
        "ada@example.com",
        "chore(build): pin the action, by Ada@Example.com\n\n**Evidence:**\n- asked by ada@example.com\n\n\
         **Reasoning:**\n- keeps actions/checkout@v4\n\n**Verification:**\n- the job passes\n\
         Signed-off-by: Ada Example <ada@example.com>\n\nSee the job.\n\
         Co-authored-by: Cy Example <cy@example.com>",
    );
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = Args {
        pr_title: Some("Pin the action (ada@example.com)".into()),
        pr_body: Some("Pins it.\n\nSigned-off-by: Ada Example <ADA@example.com>".into()),
        ..fx.args(endpoint, token)
    };
    run_pr_ingest(&args).await.expect("the run completes");

    let (agent, content, _) = commit_claim(&pool, &fx.sha("HEAD")).await;
    assert_eq!(agent, fx.repo_root);
    assert!(
        content.starts_with("[chore][build] pin the action, by (email withheld) (commit "),
        "{content}"
    );
    let stored: Vec<String> = sqlx::query_scalar("SELECT raw_content FROM evidence")
        .fetch_all(&pool)
        .await
        .expect("read the evidence");
    for text in [
        "asked by (email withheld)",
        "the job passes Signed-off-by: Ada Example <(email withheld)>",
        "See the job. Co-authored-by: Cy Example <(email withheld)>",
        "Pins it.\n\nSigned-off-by: Ada Example <(email withheld)>",
    ] {
        assert!(stored.iter().any(|s| s == text), "{text:?} in {stored:?}");
    }
    let reasons: Vec<String> = sqlx::query_scalar("SELECT explanation FROM reasoning_traces")
        .fetch_all(&pool)
        .await
        .expect("read the reasoning");
    assert!(
        reasons.iter().any(|r| r == "keeps actions/checkout@v4"),
        "{reasons:?}"
    );
    assert_no_email(
        &pool,
        &[
            "ada@example.com",
            "Ada@Example.com",
            "ADA@example.com",
            "cy@example.com",
        ],
    )
    .await;

    let before = graph(&pool).await;
    run_pr_ingest(&args).await.expect("the repeat succeeds");
    assert!(graph(&pool).await == before, "the repeat changed the graph");
}

/// The system agent writes the outside commits, so a PR with a new one is
/// refused before any write when that agent can no longer write, even though
/// its repository node is stored already.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_system_agent_stops_a_new_outside_commit_before_any_write(pool: PgPool) {
    let fx = seed(&pool).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = fx.args(endpoint, token);
    run_pr_ingest(&args).await.expect("the first run");
    sqlx::query("SELECT * FROM public.epigraph_retire_operator_link($1, 'test', true)")
        .bind(fx.repo_root)
        .execute(&pool)
        .await
        .expect("retire the link");
    run_pr_ingest(&args).await.expect("the repeat succeeds");

    fx.commit_by(UNKNOWN_AUTHOR);
    let err = refused_unwritten(&pool, &args).await;
    assert!(
        err.contains("1 of the 3 agents")
            && err.contains("the repository's system agent")
            && err.contains("retired, which is permanent"),
        "{err}"
    );
}

/// The two agents that are not git authors are checked too: the PR node comes
/// after the repository node, so an unlinked orchestrator also stopped a run
/// part-way.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unlinked_system_agent_or_orchestrator_is_named_before_any_write(pool: PgPool) {
    let fx = seed(&pool).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (endpoint, token) = serve(&pool, &fx).await;

    let args = Args {
        orchestrator_id: Some(stranger),
        orchestrator_key_file: None,
        ..fx.args(endpoint.clone(), token.clone())
    };
    let err = refused_unwritten(&pool, &args).await;
    assert!(err.contains("1 of the 4 agents"), "{err}");
    assert!(
        err.contains(&format!("the PR's orchestrator: agent {stranger}")),
        "{err}"
    );

    // Another author key file: every agent it derives is a new one, so the
    // authors look like outside contributors, whom an unlinked system agent
    // cannot be credited with either.
    let args = Args {
        author_key_file: Some(fx.repo.key_file("other.key", &"b6".repeat(32))),
        ..fx.args(endpoint, token)
    };
    let err = refused_unwritten(&pool, &args).await;
    assert!(err.contains("1 of the 2 agents"), "{err}");
    assert!(err.contains("the repository's system agent"), "{err}");
}

/// A token whose own agent is bound to no human can name no author. The
/// refusal says that, and does not list linked authors as unlinked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_token_bound_to_no_human_is_what_the_refusal_names(pool: PgPool) {
    let mut fx = seed(&pool).await;
    (fx.caller, _) = fixture::seed_agent_with_group(&pool, "unbound caller").await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let err = refused_unwritten(&pool, &fx.args(endpoint, token)).await;
    assert!(err.contains("the agent this token acts as"), "{err}");
    assert!(!err.contains(&key_of(FIRST_AUTHOR)), "{err}");
}

/// Where the binding is not armed, an orchestrator that does not exist and a
/// registered author whose claims would go to its own group are refused before
/// the repository node too. An author the server does not know is an outside
/// contributor there too, and the run completes.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unarmed_server_refuses_what_its_submit_would(pool: PgPool) {
    let fx = seed_unarmed(&pool).await;
    let (endpoint, token) = serve(&pool, &fx).await;

    let args = Args {
        orchestrator_id: Some(Uuid::new_v4()),
        orchestrator_key_file: None,
        ..fx.args(endpoint.clone(), token.clone())
    };
    let err = refused_unwritten(&pool, &args).await;
    assert!(err.contains("no such agent"), "{err}");

    fx.commit_by(UNLINKED_AUTHOR);
    registered_author(&pool, UNLINKED_AUTHOR).await;
    let args = fx.args(endpoint.clone(), token.clone());
    let err = refused_unwritten(&pool, &args).await;
    assert!(err.contains("1 of the 4 agents"), "{err}");
    assert!(
        err.contains(&key_of(UNLINKED_AUTHOR)) && err.contains("does not write"),
        "{err}"
    );
    fx.repo.git(&["reset", "-q", "--hard", "HEAD~1"]);

    fx.commit_by(UNKNOWN_AUTHOR);
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the run completes on an unarmed server");
    let commits: BTreeSet<Uuid> = nodes(&pool, "commit").await.iter().map(|n| n.1).collect();
    assert_eq!(commits, BTreeSet::from([fx.second_author, fx.repo_root]));
}

/// A linked author whose claims are private by default: the submit refuses
/// the group, not the author, and the run names the author before it writes.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_whose_group_the_token_does_not_write_is_named_before_any_write(pool: PgPool) {
    let fx = seed(&pool).await;
    sqlx::query("UPDATE agents SET default_private = true WHERE id = $1")
        .bind(fx.second_author)
        .execute(&pool)
        .await
        .expect("a private default");
    let (endpoint, token) = serve(&pool, &fx).await;
    let err = refused_unwritten(&pool, &fx.args(endpoint, token)).await;
    assert!(err.contains("1 of the 4 agents"), "{err}");
    assert!(
        err.contains(&key_of(SECOND_AUTHOR)) && err.contains("does not write"),
        "{err}"
    );
}

/// Retiring an author's link does not turn the repeat of an ingested PR into a
/// failure: it still succeeds and changes nothing. A PR with a new commit by
/// that author is refused, and is not told to link the agent again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_author_stops_a_new_pr_and_not_the_repeat_of_an_ingested_one(pool: PgPool) {
    let fx = seed(&pool).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = fx.args(endpoint, token);
    run_pr_ingest(&args).await.expect("the first run");
    sqlx::query("SELECT * FROM public.epigraph_retire_operator_link($1, 'test', true)")
        .bind(fx.second_author)
        .execute(&pool)
        .await
        .expect("retire the link");

    let before = graph(&pool).await;
    run_pr_ingest(&args).await.expect("the repeat succeeds");
    assert!(graph(&pool).await == before, "the repeat changed the graph");

    fx.commit_by(SECOND_AUTHOR);
    let err = refused_unwritten(&pool, &args).await;
    assert!(
        err.contains(&key_of(SECOND_AUTHOR)) && err.contains("retired, which is permanent"),
        "{err}"
    );
    assert!(
        err.contains("`epigraph-operator link` leaves it retired")
            && err.contains("new author key"),
        "{err}"
    );
}

/// Another service client of the same human, set up as the first; the next
/// [`serve`] gives a token of it.
async fn use_another_client(pool: &PgPool, fx: &mut Fx) {
    let (caller, _) = fixture::seed_agent_with_group(pool, "second ingester").await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ('ingester ' || $1, 'another ingester', 'service', ARRAY['claims:write'], 'active', $1, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(caller)
    .fetch_one(pool)
    .await
    .expect("the second service client");
    sqlx::query("SELECT * FROM epigraph_allow_author_binding_client($1, $2, 'test')")
        .bind(client)
        .bind(fx.human)
        .execute(pool)
        .await
        .expect("allow the second service client");
    fixture::verb_team_group_add(pool, fx.team, caller, "writer").await;
    (fx.client, fx.caller) = (client, caller);
}

/// The commit claims with their authors, and the edges from a PR node to each.
async fn credits(pool: &PgPool) -> (BTreeSet<(Uuid, Uuid, Option<String>)>, Vec<Uuid>) {
    let claims = nodes(pool, "commit").await.into_iter().collect();
    let edges = sqlx::query_scalar(
        "SELECT e.target_id FROM edges e JOIN claims c ON c.id = e.target_id \
         WHERE e.relationship = 'decomposes_to' AND c.labels @> ARRAY['node:commit'] \
         ORDER BY e.target_id",
    )
    .fetch_all(pool)
    .await
    .expect("read the edges to the commits");
    (claims, edges)
}

/// `args` with `claims` confirmed, each with the commit it is for.
fn confirming(args: Args, claims: &BTreeSet<(Uuid, Uuid, Option<String>)>) -> Args {
    Args {
        commit_claims: claims
            .iter()
            .map(|(id, _, sha)| (sha.clone().expect("a commit"), *id))
            .collect(),
        ..args
    }
}

/// Another service client repeats a run whose record it does not have. A
/// commit whose author and content are the same is answered by the claim store.
/// One whose author has been linked since is not credited a second time: the
/// run stops, and goes on once the operator confirms the claim it has.
#[sqlx::test(migrations = "../../migrations")]
async fn another_clients_run_does_not_credit_a_commit_twice(pool: PgPool) {
    let mut fx = seed(&pool).await;
    fx.commit_as("Una Known", UNKNOWN_AUTHOR, "fix(cli): another change");
    let (endpoint, token) = serve(&pool, &fx).await;
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the first run");
    let before = credits(&pool).await;
    assert_eq!((before.0.len(), before.1.len()), (2, 2), "{before:?}");

    use_another_client(&pool, &mut fx).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    run_pr_ingest(&fx.args(endpoint.clone(), token.clone()))
        .await
        .expect("the run of the other client");
    assert_eq!(credits(&pool).await, before);

    let keys = test_keys();
    linked_signer(&pool, &keys.author(UNKNOWN_AUTHOR), "una", fx.human).await;
    use_another_client(&pool, &mut fx).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = fx.args(endpoint, token);
    let err = refused_unwritten(&pool, &args).await;
    let (theirs, others): (BTreeSet<_>, BTreeSet<_>) = before
        .0
        .iter()
        .cloned()
        .partition(|c| c.2.as_deref() == Some(fx.sha("HEAD").as_str()));
    for (id, by, sha) in &theirs {
        let line = format!("{}={id}: claim {id} by agent {by}", sha.as_ref().unwrap());
        assert!(err.contains(&line), "{err}");
    }
    for (id, _, _) in &others {
        assert!(!err.contains(&id.to_string()), "{err}");
    }
    run_pr_ingest(&confirming(args, &theirs))
        .await
        .expect("the confirmed run");
    assert_eq!(credits(&pool).await, before);
}

/// Under a new author key file every author looks like an outside contributor.
/// The token's submit records still answer for the commits it stored. Without
/// them the run stops until the operator confirms each commit's claim, and
/// takes no other claim for one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_key_file_does_not_credit_a_commit_twice(pool: PgPool) {
    let fx = seed(&pool).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let run = || Args {
        author_key_file: Some(fx.repo.key_file("other.key", &"b6".repeat(32))),
        ..fx.args(endpoint.clone(), token.clone())
    };
    run_pr_ingest(&fx.args(endpoint.clone(), token.clone()))
        .await
        .expect("the first run");
    let before = credits(&pool).await;
    assert_eq!(
        before.0.iter().map(|c| c.1).collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.first_author, fx.second_author])
    );
    let rotated = GitAuthorKeys::parse(&"b6".repeat(32)).unwrap();
    linked_signer(&pool, &rotated.repo_root(), "new repo root", fx.human).await;
    run_pr_ingest(&run()).await.expect("the records answer");
    assert_eq!(credits(&pool).await, before);

    sqlx::query("DELETE FROM submit_idempotency_records")
        .execute(&pool)
        .await
        .expect("drop the submit records");
    let err = refused_unwritten(&pool, &run()).await;
    for (id, _, sha) in &before.0 {
        assert!(
            err.contains(&format!("{}={id}", sha.as_ref().unwrap())),
            "{err}"
        );
    }
    let wrong = before
        .0
        .iter()
        .map(|(_, by, sha)| (fx.resolved, *by, sha.clone()))
        .collect();
    refused_unwritten(&pool, &confirming(run(), &wrong)).await;
    run_pr_ingest(&confirming(run(), &before.0))
        .await
        .expect("the confirmed run");
    assert_eq!(credits(&pool).await, before);
    // A confirmation that settles nothing is not passed over.
    let elsewhere = BTreeSet::from([(fx.resolved, fx.human, Some("0".repeat(40)))]);
    let all = before.0.union(&elsewhere).cloned().collect();
    let err = refused_unwritten(&pool, &confirming(run(), &all)).await;
    assert!(err.contains("settles nothing"), "{err}");
}

/// Statements that seed or change a claim directly. In a `#[cfg(test)]` module
/// of their own because `tests/readme_bin_classification.rs` reads which
/// binaries write claims with their own SQL, and leaves out only such modules.
#[cfg(test)]
mod claim_rows {
    use super::*;

    /// A retracted claim by `by` that names the commit `sha`, older than the run.
    pub(super) async fn seed_naming_claim(
        pool: &PgPool,
        by: Uuid,
        team: Uuid,
        content: &str,
        sha: &str,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, created_at, properties) \
             VALUES ($1, $2, 0.8, $3, false, 'group', $4, now() - interval '9 days', \
                     jsonb_build_object('source', 'git-history', 'commit_hash', $5::text)) \
             RETURNING id",
        )
        .bind(content)
        .bind(ContentHasher::hash(content.as_bytes()).to_vec())
        .bind(by)
        .bind(team)
        .bind(sha)
        .fetch_one(pool)
        .await
        .expect("seed a claim that names a commit")
    }

    pub(super) async fn set_current(pool: &PgPool, claim: Uuid, current: bool) {
        sqlx::query("UPDATE claims SET is_current = $2 WHERE id = $1")
            .bind(claim)
            .bind(current)
            .execute(pool)
            .await
            .expect("set is_current");
    }

    /// Put `claim` in the review state `state` (migration 417), as a stage or a
    /// decision leaves it.
    pub(super) async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
        sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; \
             UPDATE claims SET candidate_state = '{state}', \
                    candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                    candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                    candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
              WHERE id = '{claim}'; \
             RESET session_replication_role;"
        ))
        .execute(pool)
        .await
        .expect("set the review state");
    }
}
use claim_rows::{seed_naming_claim, set_current, set_review_state};

/// Naming a commit does not make a claim the commit's. A claim that a teammate
/// wrote and one by an agent once linked to the commit author's human, both with
/// the commit's very content, and one of the author's own about another matter
/// stop the run alike, before it writes, and the refusal says whether the text
/// is the commit's. Retracted they stop nothing. Beside the commit's own claim
/// they change nothing, also for a token without a record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_names_a_commit_is_not_taken_for_its_own(pool: PgPool) {
    let mut fx = seed(&pool).await;
    let (teammate, _) = fixture::seed_human_operator(&pool, "teammate").await;
    fixture::verb_team_group_add(&pool, fx.team, teammate, "writer").await;
    let (once_linked, _) = fixture::seed_agent_with_group(&pool, "once linked").await;
    link(&pool, once_linked, fx.human).await;
    let mut claims = Vec::new();
    let (head, same) = (fx.sha("HEAD"), "[feat][cli] third change");
    for (by, content) in [
        (teammate, same),
        (once_linked, same),
        (fx.second_author, "another matter"),
    ] {
        let id = seed_naming_claim(&pool, by, fx.team, content, &head).await;
        claims.push((id, by));
    }
    sqlx::query("SELECT * FROM public.epigraph_retire_operator_link($1, 'test', true)")
        .bind(once_linked)
        .execute(&pool)
        .await
        .expect("retire the link");
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = fx.args(endpoint.clone(), token.clone());
    let mut refusals = BTreeSet::new();
    for &(id, by) in &claims {
        set_current(&pool, id, true).await;
        let err = refused_unwritten(&pool, &args).await;
        let text = if by == fx.second_author {
            format!("its text is \"another matter\", the commit's is {same:?}")
        } else {
            "it has the commit's text".to_string()
        };
        let line = format!("{head}={id}: claim {id} by agent {by}: {text}");
        assert!(err.contains(&line), "{err}");
        assert!(!err.contains(&fx.sha("HEAD~1")), "{err}");
        refusals.insert(
            err.replace(&id.to_string(), "<claim>")
                .replace(&by.to_string(), "<agent>")
                .replace(&text, "<text>"),
        );
        set_current(&pool, id, false).await;
    }
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    // Nor can one that was retracted be confirmed, alone or beside another.
    let retracted = BTreeSet::from([(claims[0].0, teammate, Some(head.clone()))]);
    for beside in [false, true] {
        set_current(&pool, claims[1].0, beside).await;
        let args = fx.args(endpoint.clone(), token.clone());
        let err = refused_unwritten(&pool, &confirming(args, &retracted)).await;
        assert_eq!(err.contains("settles nothing"), !beside, "{err}");
    }
    set_current(&pool, claims[1].0, false).await;

    run_pr_ingest(&args).await.expect("the run completes");
    let before = credits(&pool).await;
    assert_eq!(
        before
            .0
            .iter()
            .map(|(_, by, sha)| (*by, sha.clone().unwrap()))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            (fx.first_author, fx.sha("HEAD~1")),
            (fx.second_author, head.clone())
        ])
    );
    assert!(
        !claims
            .iter()
            .any(|(id, _)| before.0.iter().any(|c| c.0 == *id)),
        "{before:?}"
    );

    for (id, _) in claims {
        set_current(&pool, id, true).await;
    }
    use_another_client(&pool, &mut fx).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    // The commits' own claims need no confirmation.
    let args = fx.args(endpoint.clone(), token.clone());
    let err = refused_unwritten(&pool, &confirming(args, &before.0)).await;
    assert!(err.contains("settles nothing"), "{err}");
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the repeat completes");
    assert_eq!(credits(&pool).await, before);
}

/// A claim that waits for review, or was rejected, stands for no commit: the
/// commit's own (its author and content) and a teammate's alike stop the run
/// before its first write, the refusal says why, and neither can be confirmed.
/// Once it is committed the commit's own claim is taken. A rejected one stops
/// the run until its name is taken out of it, and the commit then gets a claim
/// of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_is_not_committed_stops_the_run_of_the_commit_it_names(pool: PgPool) {
    let fx = seed(&pool).await;
    let (teammate, _) = fixture::seed_human_operator(&pool, "teammate").await;
    fixture::verb_team_group_add(&pool, fx.team, teammate, "writer").await;
    let (head, same) = (fx.sha("HEAD"), "[feat][cli] third change");
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = || fx.args(endpoint.clone(), token.clone());
    let mut last = None;
    for by in [teammate, fx.second_author] {
        // Alone: a second claim that names the commit would stop the run too.
        let id = seed_naming_claim(&pool, by, fx.team, same, &head).await;
        set_current(&pool, id, true).await;
        for (state, why) in [
            ("candidate", "waits for review; commit or reject it first"),
            ("rejected", "was rejected in review"),
        ] {
            set_review_state(&pool, id, state).await;
            let line = format!("  - {head}: claim {id} by agent {by} {why}");
            let confirmed = BTreeSet::from([(id, by, Some(head.clone()))]);
            for args in [args(), confirming(args(), &confirmed)] {
                let err = refused_unwritten(&pool, &args).await;
                assert!(err.contains(&line), "{state}: {err}");
                assert!(err.contains("1 claims name commits"), "{state}: {err}");
            }
        }
        if by == teammate {
            set_current(&pool, id, false).await;
        }
        last = Some(id);
    }
    let own = last.expect("the commit's own claim");

    // The rejected claim loses the commit's name, by the run's own token.
    let answer = build_http_client(Some(&token))
        .patch(format!("{endpoint}/api/v1/claims/{own}"))
        .json(&serde_json::json!({"properties": {"commit_hash": null}}))
        .send()
        .await
        .expect("the edit is answered");
    assert_eq!(answer.status(), 200, "{:?}", answer.text().await);
    run_pr_ingest(&args()).await.expect("the commit is stored");
    let stored = nodes(&pool, "commit").await;
    assert_eq!(stored.len(), 2, "{stored:?}");
    assert!(stored.iter().all(|n| n.0 != own), "{stored:?}");
}

/// The commit's own claim is taken as soon as the reviewer commits it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commits_own_claim_is_taken_once_it_is_committed(pool: PgPool) {
    let fx = seed(&pool).await;
    let (head, same) = (fx.sha("HEAD"), "[feat][cli] third change");
    let own = seed_naming_claim(&pool, fx.second_author, fx.team, same, &head).await;
    set_current(&pool, own, true).await;
    set_review_state(&pool, own, "candidate").await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = fx.args(endpoint, token);
    refused_unwritten(&pool, &args).await;
    set_review_state(&pool, own, "committed").await;
    run_pr_ingest(&args).await.expect("the run completes");
    let (_, edges) = credits(&pool).await;
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE relationship = 'decomposes_to' AND target_id = $1",
    )
    .bind(own)
    .fetch_one(&pool)
    .await
    .expect("count the edges");
    assert_eq!(linked, 1, "{edges:?}");
}

/// What the operator does about a claim that is not the commit's, as the
/// refusal says it: the run's own token takes the name out of the claim, and
/// the run then stores the commit's claim. Confirming it instead needs a second
/// option, because its text is not the commit's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_about_another_matter_needs_a_second_word_or_loses_its_name(pool: PgPool) {
    let fx = seed(&pool).await;
    let (teammate, _) = fixture::seed_human_operator(&pool, "teammate").await;
    fixture::verb_team_group_add(&pool, fx.team, teammate, "writer").await;
    let head = fx.sha("HEAD");
    let text = "by cy@example.com, another matter\nand its second line";
    let id = seed_naming_claim(&pool, teammate, fx.team, text, &head).await;
    set_current(&pool, id, true).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let claims = BTreeSet::from([(id, teammate, Some(head.clone()))]);
    let none = BTreeSet::new();
    let run = |confirmed: bool, differs: &[&str]| Args {
        commit_claims_differ: differs.iter().map(|s| (*s).to_string()).collect(),
        ..confirming(
            fx.args(endpoint.clone(), token.clone()),
            if confirmed { &claims } else { &none },
        )
    };
    let line = format!(
        "{head}={id}: claim {id} by agent {teammate}: its text is \"by (email withheld), another \
         matter\", the commit's is \"[feat][cli] third change\""
    );
    for args in [run(false, &[]), run(true, &[]), run(false, &[&head])] {
        let err = refused_unwritten(&pool, &args).await;
        assert!(err.contains(&line), "{err}");
        // The instruction first: a log may cut the list off.
        let list = err.find(&line).unwrap();
        for part in [
            "--commit-claim <sha>=<claim>",
            "--commit-claim-differs <sha>",
            "never confirm from a script",
            r#"{"properties": {"commit_hash": null}}"#,
        ] {
            assert!(err.find(part).is_some_and(|at| at < list), "{part}: {err}");
        }
    }
    // An option for a commit without a question is not passed over.
    let other = fx.sha("HEAD~1");
    let err = refused_unwritten(&pool, &run(true, &[&head, &other])).await;
    assert!(
        err.contains(&format!("--commit-claim-differs {other} settles nothing")),
        "{err}"
    );

    let confirmed = Args {
        rev_range: Some("HEAD~1..HEAD".into()),
        pr_number: Some(99),
        ..run(true, &[&head])
    };
    run_pr_ingest(&confirmed).await.expect("confirmed twice");
    assert_eq!(nodes(&pool, "commit").await, vec![]);
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE relationship = 'decomposes_to' AND target_id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("count the edges");
    assert_eq!(linked, 1);

    let answer = build_http_client(Some(&token))
        .patch(format!("{endpoint}/api/v1/claims/{id}"))
        .json(&serde_json::json!({"properties": {"commit_hash": null}}))
        .send()
        .await
        .expect("the edit is answered");
    assert_eq!(answer.status(), 200, "{:?}", answer.text().await);
    run_pr_ingest(&run(false, &[])).await.expect("the run");
    assert_eq!(nodes(&pool, "commit").await.len(), 2);
}

/// The commit's own claim, once it is not current, stops a run that has no
/// record of it before the first write: the submit would refuse it after the
/// repository and PR nodes. Its current successor can be confirmed, and so can
/// another claim when there is no successor. A run with the record repeats.
#[sqlx::test(migrations = "../../migrations")]
async fn a_commit_whose_own_claim_is_not_current_is_the_operators_to_settle(pool: PgPool) {
    let mut fx = seed(&pool).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let first = fx.args(endpoint, token);
    run_pr_ingest(&first).await.expect("the first run");
    let head = fx.sha("HEAD");
    let own = nodes(&pool, "commit")
        .await
        .into_iter()
        .find(|n| n.2.as_ref() == Some(&head))
        .expect("the commit's claim")
        .0;
    let replace = |old: Uuid, text: &'static str| {
        let (pool, by) = (pool.clone(), fx.second_author);
        async move {
            ClaimRepository::supersede(
                &pool,
                old.into(),
                text,
                epigraph_core::TruthValue::new(0.6).unwrap(),
                "a better text",
                SupersedeActor::new(by, SupersedeTool::SupersedeClaim),
            )
            .await
            .expect("replace the claim")
            .0
        }
    };
    // In two steps: the refusal names the one that stands now.
    let middle = replace(own, "a middle text").await;
    let successor = replace(middle, "the corrected text").await;
    run_pr_ingest(&first).await.expect("the record answers");

    use_another_client(&pool, &mut fx).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = || fx.args(endpoint.clone(), token.clone());
    let author = fx.second_author;
    let line = format!(
        "{head}={successor}: claim {successor} by agent {author}, which replaced the commit's own \
         claim {own}: its text is \"the corrected text\", the commit's is \
         \"[feat][cli] third change\""
    );
    let confirmed = |claim: Uuid, differs: bool| Args {
        commit_claims_differ: differs.then(|| head.clone()).into_iter().collect(),
        ..confirming(
            args(),
            &BTreeSet::from([(claim, author, Some(head.clone()))]),
        )
    };
    for args in [
        args(),
        confirmed(successor, false),
        confirmed(middle, true),
        confirmed(own, true),
    ] {
        let err = refused_unwritten(&pool, &args).await;
        assert!(err.contains(&line), "{err}");
        assert!(!err.contains(&format!("={middle}")), "{err}");
    }
    let before = credits(&pool).await.0;
    run_pr_ingest(&confirmed(successor, true))
        .await
        .expect("the successor is taken");
    let (claims, edges) = credits(&pool).await;
    assert_eq!(claims, before, "no other claim for a commit");
    assert!(edges.contains(&successor), "{edges:?}");

    // Retracted, with nothing in its place.
    set_current(&pool, successor, false).await;
    let err = refused_unwritten(&pool, &args()).await;
    let line = format!("  - {head}: its own claim {own} by agent {author} was retracted");
    assert!(err.contains(&line), "{err}");
    let filed = seed_naming_claim(&pool, author, fx.team, "filed by hand", &head).await;
    set_current(&pool, filed, true).await;
    run_pr_ingest(&confirmed(filed, true))
        .await
        .expect("the claim filed for it is taken");
    assert_eq!(credits(&pool).await.0, before);
}

/// The run does not write as the author of a commit whose claim the operator
/// confirmed, so that author may be one the server refuses. While the claim is
/// not confirmed the refusal is about the author and mentions the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_confirmed_commit_does_not_need_its_author_to_be_admitted(pool: PgPool) {
    let fx = seed(&pool).await;
    let (teammate, _) = fixture::seed_human_operator(&pool, "teammate").await;
    fixture::verb_team_group_add(&pool, fx.team, teammate, "writer").await;
    let head = fx.sha("HEAD");
    let same = "[feat][cli] third change";
    let id = seed_naming_claim(&pool, teammate, fx.team, same, &head).await;
    set_current(&pool, id, true).await;
    sqlx::query("SELECT * FROM public.epigraph_retire_operator_link($1, 'test', true)")
        .bind(fx.second_author)
        .execute(&pool)
        .await
        .expect("retire the link");
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = || fx.args(endpoint.clone(), token.clone());
    let err = refused_unwritten(&pool, &args()).await;
    assert!(
        err.contains(&key_of(SECOND_AUTHOR)) && err.contains("1 claims that name commits"),
        "{err}"
    );
    let claims = BTreeSet::from([(id, teammate, Some(head))]);
    run_pr_ingest(&confirming(args(), &claims))
        .await
        .expect("the confirmed run");
}

/// A run by linked authors alone stores no address either, and knows its own
/// claim again although the header it was made from quotes one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_of_linked_authors_stores_no_address_and_knows_its_claims_again(pool: PgPool) {
    let mut fx = seed(&pool).await;
    fx.commit_as(
        "Second Author",
        SECOND_AUTHOR,
        "fix(cli): as cy@example.com asked\n\n**Evidence:**\n- by dee%40example.com\n\n\
         Co-authored-by: Cy <cy@example.com>",
    );
    let body = "By 12345%2BEli@users.noreply.github.com.\n\nCo-authored-by: Cy <cy@example.com>";
    let (endpoint, token) = serve(&pool, &fx).await;
    let args = |endpoint, token| Args {
        pr_body: Some(body.into()),
        ..fx.args(endpoint, token)
    };
    run_pr_ingest(&args(endpoint, token))
        .await
        .expect("the first run");
    let (agent, content, by) = commit_claim(&pool, &fx.sha("HEAD")).await;
    assert_eq!(
        (agent, content.as_str(), by),
        (
            fx.second_author,
            "[fix][cli] as (email withheld) asked",
            None
        )
    );
    assert_no_email(
        &pool,
        &[
            "cy@example.com",
            "dee%40example",
            "Eli@users",
            SECOND_AUTHOR,
        ],
    )
    .await;
    let before = credits(&pool).await;
    use_another_client(&pool, &mut fx).await;
    let (endpoint, token) = serve(&pool, &fx).await;
    let again = Args {
        pr_body: Some(body.into()),
        ..fx.args(endpoint, token)
    };
    run_pr_ingest(&again).await.expect("the other client's run");
    assert_eq!(credits(&pool).await, before);

    // A claim stored before addresses were taken out has the commit's text: it
    // can be confirmed without the second option.
    fx.commit_as(
        "Second Author",
        SECOND_AUTHOR,
        "feat(cli): for cy@example.com",
    );
    let head = fx.sha("HEAD");
    let old = "[feat][cli] for cy@example.com";
    let id = seed_naming_claim(&pool, fx.second_author, fx.team, old, &head).await;
    set_current(&pool, id, true).await;
    let err = refused_unwritten(&pool, &again).await;
    assert!(err.contains("it has the commit's text"), "{err}");
    let claims = BTreeSet::from([(id, fx.second_author, Some(head))]);
    run_pr_ingest(&confirming(again, &claims))
        .await
        .expect("the older claim is taken");
}

/// Every stored part of a commit is filtered, of the contributor's own and of
/// a colleague's in the same PR: scope, header, the three sections and the
/// names of the changed files.
#[sqlx::test(migrations = "../../migrations")]
async fn no_commit_of_the_run_stores_an_outside_contributors_address(pool: PgPool) {
    const ADA: &str = "ada@example.com";
    let fx = seed(&pool).await;
    for (name, email, file) in [
        ("Ada at example.com", ADA, "a"),
        ("Second Author", SECOND_AUTHOR, "b"),
    ] {
        let file = format!("{file}-{ADA}.txt");
        std::fs::write(fx.repo.0.join(&file), "x").unwrap();
        fx.repo.git(&["add", &file]);
        let message = format!(
            "fix({ADA}): {file} for {ADA}\n\n**Evidence:**\n- asked by {ADA}\n\n\
             **Reasoning:**\n- because {ADA} said so\n\n**Verification:**\n- {ADA} ran it"
        );
        fx.commit_as(name, email, &message);
        // CALIBRATION: each part reaches the parsed commit.
        let parsed = &parse_git_log_range(&fx.repo.0, "HEAD~1..HEAD").unwrap()[0];
        for part in [
            std::slice::from_ref(&parsed.scope),
            std::slice::from_ref(&parsed.claim_text),
            &parsed.evidence,
            &parsed.reasoning,
            &parsed.verification,
            &parsed.files_changed,
        ] {
            assert!(part.iter().any(|t| t.contains(ADA)), "{parsed:?}");
        }
    }
    let (endpoint, token) = serve(&pool, &fx).await;
    run_pr_ingest(&fx.args(endpoint, token))
        .await
        .expect("the run completes");

    let by_ada = commit_claim(&pool, &fx.sha("HEAD~1")).await;
    assert_eq!((by_ada.0, by_ada.2), (fx.repo_root, git_author(None, ADA)));
    let colleague = commit_claim(&pool, &fx.sha("HEAD")).await;
    assert_eq!((colleague.0, colleague.2), (fx.second_author, None));
    assert_no_email(&pool, &[ADA, "Ada at example.com"]).await;
}
