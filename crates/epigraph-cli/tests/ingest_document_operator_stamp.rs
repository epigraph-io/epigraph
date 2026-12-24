//! The operator `ingest-document` CLI's write transaction carries its acting
//! agent (the signer) as the session principal, so the owner-group control
//! rule decides whether the document's caller `labels` merge onto a claim the
//! ingest converges onto (backlog b5061e27; ownership P1, 2e2c3ec3: teams own,
//! writers get credit).
//!
//! Before, the transaction carried no principal: the control read answered no
//! one and the caller's labels were withheld on every converged claim,
//! whatever the operator controls.
//!
//! Driven as the real binary, on both logins a maintenance DSN takes: the
//! `#[sqlx::test]` superuser, and a NOSUPERUSER member of
//! `epigraph_maintenance` (the documented production shape). Both bypass row
//! security, so nothing but the control rule stands between a caller's label
//! and the row, and an answer that read the login would merge everywhere.
//!
//! Pinned:
//! * the signer writes the claim's group: the labels merge, whoever wrote it;
//! * the signer writes nothing, its human operator writes the group: they
//!   merge (a label write reaches the operator's teams, migration 392);
//! * the signer WROTE the claim but no longer writes its group: withheld and
//!   counted in the answer, while the rest of the ingest still lands on that
//!   claim (its `doi:` label, the paper's `asserts` edge, the paragraph's
//!   `decomposes_to` edge above it, its BBA);
//! * the signer cannot be resolved to a viewer: no stamp, withheld, counted,
//!   and said on stderr, whether the read failed in the database or after it
//!   answered (the read's own principal must not stay on the transaction);
//! * a read that answers after a statement error still stamps;
//! * the stamp narrows nothing: a signer that writes NO group still ingests
//!   into its own personal group, and one that reaches a team only through its
//!   human still ingests into that team;
//! * the recorded writer of the ingest's edges is the signer's home group, which
//!   also owns its public claim-to-claim edges (the world does when no principal
//!   is stamped), and its claims are credited to the signer;
//! * the belief half, a second transaction, carries the same principal.

mod viewer_fixture;

use std::process::Command;

use epigraph_crypto::{AgentSigner, ContentHasher};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_ingest-document");
const ATOM: &str = "An existing team claim, restated verbatim as an atom.";
const DOI: &str = "10.9999/operator-stamp";
const CALLER_LABELS: [&str; 2] = ["resolved", "stage:operator"];

/// The login the CLI's maintenance DSN names.
#[derive(Clone, Copy, Debug)]
enum Login {
    Superuser,
    MaintenanceMember,
}

struct Run {
    json: serde_json::Value,
    stderr: String,
}

/// The CLI's signer, registered before the run; its key is `[0x51; 32]`.
struct Signer {
    agent: Uuid,
    home: Uuid,
    key_hex: String,
}

async fn signer(pool: &PgPool) -> Signer {
    let key = [0x51; 32];
    let pk = AgentSigner::from_bytes(&key).expect("signer").public_key();
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type) \
         VALUES ($1, 'operator-stamp', 'software_agent') RETURNING id",
    )
    .bind(pk.as_slice())
    .fetch_one(pool)
    .await
    .expect("register the signer");
    let mut conn = pool.acquire().await.expect("acquire");
    let home = epigraph_db::AgentRepository::ensure_personal_group(&mut conn, agent)
        .await
        .expect("the signer's personal group");
    Signer {
        agent,
        home,
        key_hex: hex::encode(key),
    }
}

async fn team(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'stamp team', 'did:epigraph:test-team:' || $1::text, \
                 decode(repeat('ab', 32), 'hex'), 'team')",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// A public claim owned by `group`, holding the atom's content.
async fn team_claim(pool: &PgPool, author: Uuid, group: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, 0.5, $3, true, 'public', $4, ARRAY['backlog']) RETURNING id",
    )
    .bind(ATOM)
    .bind(ContentHasher::hash(ATOM.as_bytes()).as_slice())
    .bind(author)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed the team's claim")
}

async fn operated_by_human(pool: &PgPool, agent: Uuid) -> Uuid {
    let (human, _) = fixture::seed_human_operator(pool, "operator-stamp-human").await;
    let mut conn = pool.acquire().await.expect("acquire");
    let link = epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("operator link");
    assert!(link.link_live, "PREMISE: the operator link is live");
    human
}

/// Run the binary over a paper whose one atom is [`ATOM`], carrying
/// [`CALLER_LABELS`]; it must succeed.
async fn ingest(pool: &PgPool, login: Login, signer: &Signer, extra: &[&str]) -> Run {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let role = format!("stamp_maint_{}", Uuid::new_v4().simple());
    let dsn = match login {
        Login::Superuser => url.clone(),
        Login::MaintenanceMember => {
            sqlx::query(&format!(
                "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER \
                 IN ROLE epigraph_maintenance"
            ))
            .execute(pool)
            .await
            .expect("create the maintenance login");
            let (scheme, rest) = url.split_once("://").expect("scheme");
            let (_, host) = rest.split_once('@').expect("credentials");
            format!("{scheme}://{role}:probe-only@{host}")
        }
    };
    let doc = serde_json::json!({
        "source": {"title": "Operator stamp paper", "doi": DOI, "source_type": "Paper",
                   "authors": []},
        "thesis": "The operator's own control decides.",
        "thesis_derivation": "TopDown",
        "sections": [{"title": "One", "paragraphs": [{
            "text": "A paragraph restating the team's claim.",
            "atoms": [ATOM],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": [],
        "labels": CALLER_LABELS
    });
    let file = std::env::temp_dir().join(format!("operator-stamp-{}.json", Uuid::new_v4()));
    std::fs::write(&file, doc.to_string()).expect("write the extraction");
    let out = Command::new(BIN)
        .arg("--file")
        .arg(&file)
        .args(extra)
        .env("EPIGRAPH_INGEST_AGENT_KEY", &signer.key_hex)
        .env("DATABASE_URL", &dsn)
        .env("MAINTENANCE_DATABASE_URL", &dsn)
        // The default log filter is part of what is pinned: no RUST_LOG, and
        // no `.env` found from the working directory to set one.
        .env_remove("RUST_LOG")
        .current_dir(std::env::temp_dir())
        .env_remove("OPENAI_API_KEY")
        .output()
        .expect("spawn ingest-document");
    let _ = std::fs::remove_file(&file);
    // The role is cluster-global: dropped BEFORE any assertion.
    if matches!(login, Login::MaintenanceMember) {
        sqlx::query(&format!("DROP ROLE {role}"))
            .execute(pool)
            .await
            .expect("drop the maintenance login");
    }
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{login:?}: the ingest must succeed\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
    );
    Run {
        json: serde_json::from_str(&stdout).expect("stdout is the ingest's JSON"),
        stderr,
    }
}

async fn labels_of(pool: &PgPool, claim: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT COALESCE(labels, ARRAY[]::text[]) FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read labels")
}

/// The document converged onto `claim`: no second row holds the atom.
async fn assert_converged(pool: &PgPool, claim: Uuid) {
    let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(ATOM)
        .fetch_all(pool)
        .await
        .expect("rows with the atom's content");
    assert_eq!(rows, vec![claim], "PREMISE: the atom converges");
}

async fn assert_merged(pool: &PgPool, login: Login, claim: Uuid, run: &Run) {
    assert_converged(pool, claim).await;
    let labels = labels_of(pool, claim).await;
    for want in CALLER_LABELS {
        assert!(
            labels.iter().any(|l| l == want),
            "{login:?}: {want:?} must merge onto a claim the operator controls: {labels:?}\n{}",
            run.stderr
        );
    }
    assert_eq!(
        run.json["converged_claims_caller_labels_withheld"], 0,
        "{login:?}: nothing was withheld: {}",
        run.json
    );
}

/// The caller's labels stayed off `claim` and the answer says so; the
/// document's own `doi:` label landed, so the converged branch ran.
async fn assert_withheld(pool: &PgPool, login: Login, claim: Uuid, run: &Run) {
    assert_converged(pool, claim).await;
    let labels = labels_of(pool, claim).await;
    for refused in CALLER_LABELS {
        assert!(
            !labels.iter().any(|l| l == refused),
            "{login:?}: {refused:?} reached a claim the operator does not control: {labels:?}"
        );
    }
    assert!(
        labels.contains(&format!("doi:{DOI}")),
        "{login:?}: the document's doi: label lands: {labels:?}"
    );
    assert_eq!(
        run.json["converged_claims_caller_labels_withheld"], 1,
        "{login:?}: the withheld labels must be reported: {}",
        run.json
    );
}

/// `(relationship, source_type, writer_group_id, owner_group_id)` of an edge.
type EdgeRow = (String, String, Option<Uuid>, Uuid);

/// Every edge ending on `claim`.
async fn edges_onto(pool: &PgPool, claim: Uuid) -> Vec<EdgeRow> {
    sqlx::query_as(
        "SELECT relationship::text, source_type::text, writer_group_id, owner_group_id FROM edges \
          WHERE target_id = $1 AND target_type = 'claim' ORDER BY 1, 2",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("edges onto the claim")
}

/// The one owner of the `source -relationship->` edges in `edges`; at least one
/// must exist.
fn edge_owner(edges: &[EdgeRow], source: &str, relationship: &str) -> Uuid {
    let mut owners: Vec<Uuid> = edges
        .iter()
        .filter(|(r, s, _, _)| r == relationship && s == source)
        .map(|e| e.3)
        .collect();
    owners.dedup();
    assert_eq!(owners.len(), 1, "{source} -{relationship}->: {edges:?}");
    owners[0]
}

/// The signer writes the team; a colleague wrote the claim.
async fn labels_merge_onto_a_claim_the_signer_controls(pool: PgPool, login: Login) {
    let s = signer(&pool).await;
    let (colleague, _) = fixture::seed_agent_with_group(&pool, "stamp-colleague").await;
    let team = team(&pool).await;
    member(&pool, team, s.agent, "writer").await;
    let claim = team_claim(&pool, colleague, team).await;

    let run = ingest(&pool, login, &s, &["--visibility", "public"]).await;
    assert_merged(&pool, login, claim, &run).await;

    // The audit half: every edge the walk wrote onto the claim records the
    // signer's home group as its writer, and the claim keeps its author.
    let edges = edges_onto(&pool, claim).await;
    assert!(
        edges.iter().any(|(r, _, _, _)| r == "asserts"),
        "{login:?}: {edges:?}"
    );
    for (relationship, source, writer, _) in &edges {
        assert_eq!(
            *writer,
            Some(s.home),
            "{login:?}: {source} -{relationship}-> claim records the operator as writer: {edges:?}"
        );
    }
    // D8 (migrations 120, 413): a public claim-to-claim edge is its writer's; a
    // structural one stays the world's.
    assert_eq!(edge_owner(&edges, "claim", "decomposes_to"), s.home);
    assert_eq!(edge_owner(&edges, "paper", "asserts"), Uuid::nil());
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("author");
    assert_eq!(author, colleague, "{login:?}: the claim keeps its author");
}

#[sqlx::test(migrations = "../../migrations")]
async fn labels_merge_onto_a_claim_the_signer_controls_as_a_superuser(pool: PgPool) {
    labels_merge_onto_a_claim_the_signer_controls(pool, Login::Superuser).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn labels_merge_onto_a_claim_the_signer_controls_as_a_maintenance_member(pool: PgPool) {
    labels_merge_onto_a_claim_the_signer_controls(pool, Login::MaintenanceMember).await;
}

/// The signer holds no row in the team; its live human operator writes it.
#[sqlx::test(migrations = "../../migrations")]
async fn labels_merge_onto_a_claim_the_signers_human_controls(pool: PgPool) {
    let login = Login::MaintenanceMember;
    let s = signer(&pool).await;
    let human = operated_by_human(&pool, s.agent).await;
    let team = team(&pool).await;
    member(&pool, team, human, "writer").await;
    assert!(
        !fixture::has_unrevoked_row(&pool, team, s.agent).await,
        "PREMISE: the signer holds no team row"
    );
    let claim = team_claim(&pool, human, team).await;

    let run = ingest(&pool, login, &s, &["--visibility", "public"]).await;
    assert_merged(&pool, login, claim, &run).await;
}

/// The signer WROTE the claim and only reads its group now. The login could
/// write any row, so only the control rule withholds the labels, and the rest
/// of the ingest must be as wide as it was.
async fn labels_are_withheld_from_a_claim_the_signer_does_not_control(pool: PgPool, login: Login) {
    let s = signer(&pool).await;
    let team = team(&pool).await;
    member(&pool, team, s.agent, "reader").await;
    let claim = team_claim(&pool, s.agent, team).await;

    let run = ingest(&pool, login, &s, &["--visibility", "public"]).await;
    assert_withheld(&pool, login, claim, &run).await;

    assert_eq!(run.json["converged_claims_unlabelled"], 0, "{}", run.json);
    assert_eq!(
        run.json["refused_root_attach"]
            .as_array()
            .map_or(0, Vec::len),
        0,
        "{login:?}: a privileged walk attaches above any root: {}",
        run.json
    );
    assert_eq!(run.json["claims_missing_bba"], 0, "{login:?}: {}", run.json);
    let edges = edges_onto(&pool, claim).await;
    for (want, source) in [("asserts", "paper"), ("decomposes_to", "claim")] {
        assert!(
            edges.iter().any(|(r, st, _, _)| r == want && st == source),
            "{login:?}: the {source} -{want}-> edge still lands on the claim: {edges:?}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn labels_are_withheld_from_a_claim_the_signer_does_not_control_as_a_superuser(pool: PgPool) {
    labels_are_withheld_from_a_claim_the_signer_does_not_control(pool, Login::Superuser).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn labels_are_withheld_from_a_claim_the_signer_does_not_control_as_a_maintenance_member(
    pool: PgPool,
) {
    labels_are_withheld_from_a_claim_the_signer_does_not_control(pool, Login::MaintenanceMember)
        .await;
}

/// The signer writes the team and so does its human, but its viewer cannot be
/// resolved: the operator-readable-teams read runs `body` and fails (the control
/// read does not use it). The ingest runs unstamped, as before: labels withheld,
/// counted, and the reason on stderr. Red if this arm stamped the agent with
/// groups read some other way, or refused the ingest.
///
/// The human is what makes a bare principal show: the signer's own membership
/// controls nothing without the stamped write set, but the `Label` rule reaches
/// the human's teams from the principal alone (migration 392).
async fn an_unresolved_principal_leaves_no_stamp(pool: PgPool, body: &str) {
    let login = Login::MaintenanceMember;
    let s = signer(&pool).await;
    let team = team(&pool).await;
    member(&pool, team, s.agent, "writer").await;
    let human = operated_by_human(&pool, s.agent).await;
    member(&pool, team, human, "writer").await;
    let claim = team_claim(&pool, s.agent, team).await;
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION public.epigraph_readable_teams(p_agent uuid) \
         RETURNS TABLE (group_id uuid, via text) LANGUAGE plpgsql STABLE SECURITY DEFINER \
         SET search_path = pg_catalog, pg_temp AS $$ BEGIN {body} END $$"
    ))
    .execute(&pool)
    .await
    .expect("inject the resolution fault");

    let run = ingest(&pool, login, &s, &["--visibility", "public"]).await;
    assert_withheld(&pool, login, claim, &run).await;
    assert!(
        run.stderr.contains("carries NO principal"),
        "the unstamped run is disclosed on stderr:\n{}",
        run.stderr
    );
    let edges = edges_onto(&pool, claim).await;
    assert!(!edges.is_empty(), "the ingest still landed");
    assert!(
        edges.iter().all(|(_, _, writer, _)| writer.is_none()),
        "no writer is invented for an unresolved principal: {edges:?}"
    );
    // The source claim's group's (migration 482), with no principal needed.
    let parent_group: Uuid = sqlx::query_scalar(
        "SELECT c.owner_group_id FROM edges e JOIN claims c ON c.id = e.source_id \
          WHERE e.target_id = $1 AND e.relationship = 'decomposes_to'",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("the parent's group");
    assert!(!parent_group.is_nil(), "PREMISE: the parent has an owner");
    assert_eq!(
        edge_owner(&edges, "claim", "decomposes_to"),
        parent_group,
        "{edges:?}"
    );
}

/// The statement fails in the database, which aborts the transaction it runs
/// on: red if the read is not undone before the ingest goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unresolved_principal_withholds_the_labels_and_says_so(pool: PgPool) {
    an_unresolved_principal_leaves_no_stamp(
        pool,
        "RAISE EXCEPTION 'injected: the principal cannot be resolved';",
    )
    .await;
}

/// The statement SUCCEEDS and its answer cannot be decoded (a NULL group id), so
/// the transaction is healthy and carries the principal the read stamped to be
/// answered. Red if that principal outlives the read: the labels would merge.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unresolved_principals_own_read_leaves_no_principal_behind(pool: PgPool) {
    an_unresolved_principal_leaves_no_stamp(
        pool,
        "RETURN QUERY SELECT NULL::uuid, 'operator'::text;",
    )
    .await;
}

/// A database without `epigraph_readable_teams` (before migration 234): the
/// signer resolves to its own groups, after a statement error. The ingest is
/// stamped and lands. Red if the read is undone only when it fails.
#[sqlx::test(migrations = "../../migrations")]
async fn a_signer_resolved_after_a_statement_error_is_still_stamped(pool: PgPool) {
    let login = Login::MaintenanceMember;
    let s = signer(&pool).await;
    let (colleague, _) = fixture::seed_agent_with_group(&pool, "stamp-colleague").await;
    let team = team(&pool).await;
    member(&pool, team, s.agent, "writer").await;
    let claim = team_claim(&pool, colleague, team).await;
    sqlx::query(
        "ALTER FUNCTION public.epigraph_readable_teams(uuid) RENAME TO readable_teams_gone",
    )
    .execute(&pool)
    .await
    .expect("take the function away");

    let run = ingest(&pool, login, &s, &["--visibility", "public"]).await;
    assert_merged(&pool, login, claim, &run).await;
    assert!(
        !run.stderr.contains("carries NO principal"),
        "the signer resolved:\n{}",
        run.stderr
    );
    let edges = edges_onto(&pool, claim).await;
    assert!(!edges.is_empty(), "the ingest landed on the claim");
    assert!(
        edges
            .iter()
            .all(|(_, _, writer, _)| *writer == Some(s.home)),
        "every edge records the signer's home group: {edges:?}"
    );
}

/// A signer whose only membership is `reader` of its own personal group
/// writes NO group, so a row check would refuse every row of this ingest. The
/// privileged ingest writes them, credited to the signer, as it did unstamped.
///
/// Also reads the principal the BELIEF half (its own transaction) writes under,
/// through a probe trigger on the rows it writes: on this login no stored row
/// shows it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_signer_that_writes_no_group_still_ingests(pool: PgPool) {
    let s = signer(&pool).await;
    sqlx::query("UPDATE group_memberships SET role = 'reader' WHERE agent_id = $1")
        .bind(s.agent)
        .execute(&pool)
        .await
        .expect("demote the signer in its own group");
    for ddl in [
        "CREATE TABLE public.stamp_probe (principal text)",
        "CREATE FUNCTION public.stamp_probe_record() RETURNS trigger LANGUAGE plpgsql \
         SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN \
         INSERT INTO public.stamp_probe \
         VALUES (COALESCE(current_setting('epigraph.principal_id', true), '')); \
         RETURN NEW; END $$",
        "CREATE TRIGGER stamp_probe AFTER INSERT ON public.mass_functions \
         FOR EACH ROW EXECUTE FUNCTION public.stamp_probe_record()",
    ] {
        sqlx::query(ddl).execute(&pool).await.expect("probe");
    }

    let run = ingest(
        &pool,
        Login::MaintenanceMember,
        &s,
        &["--visibility", "private"],
    )
    .await;
    let rows: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT agent_id, owner_group_id FROM claims ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("claims");
    assert_eq!(rows.len(), 4, "thesis, section, paragraph, atom: {rows:?}");
    assert!(
        rows.iter().all(|r| *r == (s.agent, s.home)),
        "credited to the signer, owned by its home group: {rows:?}"
    );
    let principals: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT principal FROM public.stamp_probe")
            .fetch_all(&pool)
            .await
            .expect("probe rows");
    assert_eq!(
        principals,
        vec![s.agent.to_string()],
        "every belief row is written under the signer's principal"
    );
    assert_eq!(run.json["claims_missing_bba"], 0, "{}", run.json);
}

/// `--group-id` names a team the signer holds no membership of; its human
/// writes it, which is what admits the ingest. The stamp must not take that
/// away, and the claims are the team's, credited to the signer.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_into_a_team_only_the_signers_human_writes_still_lands(pool: PgPool) {
    let s = signer(&pool).await;
    let human = operated_by_human(&pool, s.agent).await;
    let team = team(&pool).await;
    member(&pool, team, human, "writer").await;

    let team_arg = team.to_string();
    let extra = ["--visibility", "team", "--group-id", team_arg.as_str()];
    let run = ingest(&pool, Login::MaintenanceMember, &s, &extra).await;
    let rows: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT agent_id, owner_group_id FROM claims ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("claims");
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(
        rows.iter().all(|r| *r == (s.agent, team)),
        "credited to the signer, owned by the team: {rows:?}"
    );
    assert_eq!(run.json["claims_missing_bba"], 0, "{}", run.json);
}
