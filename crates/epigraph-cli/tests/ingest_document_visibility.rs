//! The operator `ingest-document` CLI writes a paper where the D-V1 default
//! puts its acting agent's claims, never public by default (operator ruling,
//! 2026-11-10: "papers automatically go into the team visibility of the
//! ingester but not public").
//!
//! Driven as the real binary, because the CLI's walk is the only one that runs
//! on `MaintenancePool` (`IngestTx::Privileged`, whose owner group comes from
//! `default_decl_for_author`); every MCP ingest test exercises the stamped arm.
//! The acting agent is the CLI's signer (`--agent-key`), registered here before
//! the run so a team membership can be given to it first.
//!
//! Pinned, each on its own fresh database:
//! * no `--visibility`, the agent writes exactly one team: every claim the
//!   ingest creates is `group` over that team;
//! * no `--visibility`, two writable teams and a default team: the default;
//! * no `--visibility`, an agent in no team, operated by a human with two teams
//!   and a default team: the human's default (the agent's own default unset);
//! * the same, with the agent's own default set but stale (membership revoked):
//!   still the human's default, because each default is checked on its own;
//! * an agent whose own default is writable: its own, not its human's;
//! * no `--visibility`, the agent writes no team: every claim is `group` over
//!   its own personal group (private), none public;
//! * `--visibility public`: public, so a caller can still ask for it;
//! * no key at all is REFUSED before anything is written (backlog bfc2eff8:
//!   the old built-in `document-ingest-cli` signer's key is computable by
//!   anyone), and so is that key given explicitly; a fresh teamless key given
//!   in `EPIGRAPH_INGEST_AGENT_KEY` or `--agent-key-file` lands private, and
//!   the stderr line says so; the only-team and public cases check that line
//!   too;
//! * `--visibility public --group-id <uuid>`: refused before any connection,
//!   as the MCP tools refuse it.
//!
//! Also here, for its driver: under the default log filter a redacted failure
//! leaves its cause on stderr, without the text of the claim it failed on.

mod viewer_fixture;

use std::path::PathBuf;
use std::process::Command;

use epigraph_crypto::AgentSigner;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_ingest-document");

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={:?}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

/// A one-section paper whose text is unique to this run.
fn extraction_file() -> PathBuf {
    let tag = Uuid::new_v4();
    let doc = serde_json::json!({
        "source": {
            "title": format!("CLI visibility paper {tag}"),
            "doi": format!("10.1234/cli-visibility-{tag}"),
            "source_type": "Paper",
            "authors": [{"name": "Ada Example", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("Ingested papers default to the ingester's team {tag}"),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Intro",
            "paragraphs": [{
                "text": format!("A default ingest is never public {tag}"),
                "atoms": [format!("A default ingest is never public {tag}")],
                "generality": [3],
                "confidence": 0.8
            }]
        }],
        "relationships": []
    });
    let path = std::env::temp_dir().join(format!("cli-visibility-{tag}.json"));
    std::fs::write(&path, doc.to_string()).expect("write the extraction");
    path
}

/// Register the agent the CLI will act as (`--agent-key` = `[seed; 32]`).
async fn cli_agent(pool: &PgPool, seed: u8) -> (Uuid, String) {
    let key = [seed; 32];
    let pk = AgentSigner::from_bytes(&key).expect("signer").public_key();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type) \
         VALUES ($1, 'cli-visibility', 'system') RETURNING id",
    )
    .bind(pk.as_slice())
    .fetch_one(pool)
    .await
    .expect("register the cli agent");
    (id, hex::encode(key))
}

/// A keyed TEAM group with `agent` as a writer.
async fn team_with_writer(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = team(pool).await;
    add_writer(pool, id, agent).await;
    id
}

/// A keyed TEAM group with no members.
async fn team(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'cli team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_writer(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn set_default_team(pool: &PgPool, agent: Uuid, group: Uuid) {
    sqlx::query("UPDATE agents SET default_group_id = $2 WHERE id = $1")
        .bind(agent)
        .bind(group)
        .execute(pool)
        .await
        .expect("set the default team");
}

/// Every claim `agent` authored is `group` over `team`, and there is one.
async fn assert_all_in(pool: &PgPool, agent: Uuid, team: Uuid, run: &Run, why: &str) {
    let rows = authored(pool, agent).await;
    assert!(
        rows.len() >= 3,
        "claims were created: {rows:?}\n{}",
        run.show()
    );
    for (visibility, owner, _) in &rows {
        assert_eq!(
            (visibility.as_str(), *owner),
            ("group", team),
            "{why}: {rows:?}"
        );
    }
}

async fn ingest(pool: &PgPool, agent_key: &str, extra: &[&str]) -> Run {
    run_cli(pool, Some(agent_key), extra).await
}

/// Run the binary; `agent_key: None` passes no key at all.
async fn run_cli(pool: &PgPool, agent_key: Option<&str>, extra: &[&str]) -> Run {
    run_cli_with(pool, |cmd| {
        if let Some(key) = agent_key {
            cmd.arg("--agent-key").arg(key);
        }
        cmd.args(extra);
    })
    .await
}

/// Run the binary on `pool` with `configure` adding the key and extra
/// arguments; the key environment variable is cleared first, so only what
/// `configure` sets reaches the child.
async fn run_cli_with(pool: &PgPool, configure: impl FnOnce(&mut Command)) -> Run {
    let url = fixture::database_url_for(pool).await;
    let file = extraction_file();
    let mut cmd = Command::new(BIN);
    cmd.arg("--file")
        .arg(&file)
        .env_remove("EPIGRAPH_INGEST_AGENT_KEY")
        .env("RUST_LOG", "warn");
    configure(&mut cmd);
    let out = cmd
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env_remove("OPENAI_API_KEY")
        .output()
        .expect("spawn ingest-document");
    let _ = std::fs::remove_file(&file);
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `(visibility, owner_group_id, owner kind)` of every claim `agent` authored.
async fn authored(pool: &PgPool, agent: Uuid) -> Vec<(String, Uuid, String)> {
    sqlx::query_as(
        "SELECT c.visibility::text, c.owner_group_id, g.kind::text \
         FROM claims c JOIN groups g ON g.id = c.owner_group_id \
         WHERE c.agent_id = $1",
    )
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("read the ingest's claims")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_default_cli_ingest_lands_in_the_acting_agents_only_team(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x31).await;
    let team = team_with_writer(&pool, agent).await;

    let run = ingest(&pool, &key, &[]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());

    let rows = authored(&pool, agent).await;
    assert!(
        rows.len() >= 3,
        "the ingest created its thesis, paragraph and atom claims: {rows:?}\n{}",
        run.show()
    );
    for (visibility, owner, _) in &rows {
        assert_eq!(
            (visibility.as_str(), *owner),
            ("group", team),
            "a default CLI ingest goes to the acting agent's only team, never public: {rows:?}"
        );
    }
    assert_tenancy_line(&run, "TEAM", team, None);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_default_cli_ingest_with_no_team_lands_private(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x32).await;

    let run = ingest(&pool, &key, &[]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());

    let rows = authored(&pool, agent).await;
    assert!(
        rows.len() >= 3,
        "claims were created: {rows:?}\n{}",
        run.show()
    );
    let personal: Uuid = sqlx::query_scalar(
        "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the acting agent's personal group");
    for (visibility, owner, kind) in &rows {
        assert_eq!(
            (visibility.as_str(), *owner, kind.as_str()),
            ("group", personal, "personal"),
            "no team: a default CLI ingest is private to the acting agent, never public: {rows:?}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_explicit_public_cli_ingest_lands_public(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x33).await;
    // A team the agent writes, so `public` is not merely the absence of one.
    team_with_writer(&pool, agent).await;
    // Migration 365: a public ingest needs a licence that permits retention.
    viewer_fixture::papers_default_to_an_open_licence(&pool).await;

    let run = ingest(&pool, &key, &["--visibility", "public"]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());

    let rows = authored(&pool, agent).await;
    assert!(
        rows.len() >= 3,
        "claims were created: {rows:?}\n{}",
        run.show()
    );
    assert!(
        rows.iter().all(|(v, _, _)| v == "public"),
        "an explicit --visibility public still writes public: {rows:?}"
    );
    assert_tenancy_line(&run, "PUBLIC", rows[0].1, None);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_group_id_with_public_is_refused_before_any_write(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x34).await;
    let team = team_with_writer(&pool, agent).await;

    let team_arg = team.to_string();
    let run = ingest(
        &pool,
        &key,
        &["--visibility", "public", "--group-id", &team_arg],
    )
    .await;
    assert_ne!(run.code, Some(0), "{}", run.show());
    assert!(
        run.stderr.contains("takes no group_id"),
        "the MCP tools' refusal, verbatim: {}",
        run.show()
    );
    assert!(authored(&pool, agent).await.is_empty(), "nothing written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_default_cli_ingest_uses_the_acting_agents_default_team(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x35).await;
    team_with_writer(&pool, agent).await;
    let chosen = team_with_writer(&pool, agent).await;
    set_default_team(&pool, agent, chosen).await;

    let run = ingest(&pool, &key, &[]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());
    assert_all_in(
        &pool,
        agent,
        chosen,
        &run,
        "two writable teams: the agent's default team decides",
    )
    .await;
}

/// The post-deploy shape: a human with a default team, and the CLI run with
/// the key of an agent operated by that human, which is in no team itself.
#[sqlx::test(migrations = "../../migrations")]
async fn a_default_cli_ingest_by_an_operated_agent_uses_its_humans_default_team(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x36).await;
    let (human, _) = fixture::seed_human_operator(&pool, "cli-visibility-human").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
            .await
            .expect("live link");
    }
    let other = team(&pool).await;
    add_writer(&pool, other, human).await;
    let chosen = team(&pool).await;
    add_writer(&pool, chosen, human).await;
    set_default_team(&pool, human, chosen).await;

    let run = ingest(&pool, &key, &[]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());
    assert_all_in(
        &pool,
        agent,
        chosen,
        &run,
        "an operated agent with no default of its own takes its human's default team",
    )
    .await;
}

/// An operated agent linked to a fresh human operator.
async fn operated_by_human(pool: &PgPool, agent: Uuid, name: &str) -> Uuid {
    let (human, _) = fixture::seed_human_operator(pool, name).await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("live link");
    human
}

async fn revoke_membership(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() \
         WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("revoke the membership");
}

/// D-V1 checks each default on its own: the agent's default team is set but
/// stale (its membership was revoked after it was set), so its human's
/// default team decides. The human writes TWO teams, so the only-team arm
/// cannot pick the right answer by accident; before the fix the stale own
/// default hid the human's and the paper landed private.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stale_own_default_falls_through_to_the_humans_default_team(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x37).await;
    let human = operated_by_human(&pool, agent, "cli-visibility-stale").await;
    let stale = team_with_writer(&pool, agent).await;
    set_default_team(&pool, agent, stale).await;
    revoke_membership(&pool, stale, agent).await;
    let other = team(&pool).await;
    add_writer(&pool, other, human).await;
    let chosen = team(&pool).await;
    add_writer(&pool, chosen, human).await;
    set_default_team(&pool, human, chosen).await;

    let run = ingest(&pool, &key, &[]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());
    assert_all_in(
        &pool,
        agent,
        chosen,
        &run,
        "the agent's own default is no longer writable, so its human's default team decides",
    )
    .await;
}

/// The other half of the chain's order: an agent's own default that IS still
/// writable beats a different, also writable, default of its human.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writable_own_default_beats_the_humans_default_team(pool: PgPool) {
    let (agent, key) = cli_agent(&pool, 0x38).await;
    let human = operated_by_human(&pool, agent, "cli-visibility-precedence").await;
    let own = team_with_writer(&pool, agent).await;
    set_default_team(&pool, agent, own).await;
    let humans = team(&pool).await;
    add_writer(&pool, humans, human).await;
    let other = team(&pool).await;
    add_writer(&pool, other, human).await;
    set_default_team(&pool, human, humans).await;

    let run = ingest(&pool, &key, &[]).await;
    assert_eq!(run.code, Some(0), "{}", run.show());
    assert_all_in(
        &pool,
        agent,
        own,
        &run,
        "the agent's own writable default team comes before its human's",
    )
    .await;
}

/// The stderr line the CLI prints after a successful ingest: the visibility,
/// the owner group and, when given, a fragment of D-V1's note. stdout stays the
/// ingest's JSON.
fn assert_tenancy_line(run: &Run, visibility: &str, owner: Uuid, note: Option<&str>) {
    let line = run
        .stderr
        .lines()
        .find(|l| l.starts_with("ingest-document: new claims written "))
        .unwrap_or_else(|| panic!("no tenancy line on stderr:\n{}", run.show()));
    assert!(
        line.contains(&format!("written {visibility} (owner group {owner})")),
        "the line names where the claims landed ({visibility}, {owner}): {line}"
    );
    if let Some(note) = note {
        assert!(line.contains(note), "the line carries D-V1's note: {line}");
    }
    assert!(
        !run.stdout.contains("ingest-document: new claims written"),
        "the tenancy line is on stderr, not in the JSON on stdout:\n{}",
        run.show()
    );
}

/// Backlog bfc2eff8: the CLI has no default signer. Run with no key, it
/// refuses before writing anything (no paper, no claim, and no row for the old
/// built-in `document-ingest-cli` agent), naming the ways to give a key; given
/// that agent's key explicitly (recomputed from its public name), it refuses
/// the same way.
#[sqlx::test(migrations = "../../migrations")]
async fn the_cli_refuses_to_ingest_without_a_real_key(pool: PgPool) {
    let legacy = epigraph_crypto::did_key::keypair_from_name("document-ingest-cli");
    let legacy_hex = hex::encode(legacy.secret_key());
    let papers = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM papers")
            .fetch_one(&pool)
            .await
            .expect("count papers")
    };
    let claims = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM claims")
            .fetch_one(&pool)
            .await
            .expect("count claims")
    };
    let (papers_before, claims_before) = (papers().await, claims().await);

    for (what, key) in [
        ("no key", None),
        ("the legacy key", Some(legacy_hex.as_str())),
    ] {
        let run = run_cli(&pool, key, &[]).await;
        assert_ne!(run.code, Some(0), "{what} must be refused:\n{}", run.show());
        assert!(
            run.stderr.contains("anyone"),
            "{what}: the refusal says why:\n{}",
            run.show()
        );
        assert!(
            !run.stderr.contains(&legacy_hex[..16]),
            "{what}: the refusal must not echo a key:\n{}",
            run.show()
        );
    }
    let run = run_cli(&pool, None, &[]).await;
    assert!(
        run.stderr.contains("--agent-key-file") && run.stderr.contains("EPIGRAPH_INGEST_AGENT_KEY"),
        "no key: the refusal names the ways to give one:\n{}",
        run.show()
    );

    assert_eq!(papers().await, papers_before, "no paper row was written");
    assert_eq!(claims().await, claims_before, "no claim was written");
    let legacy_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE public_key = $1")
        .bind(legacy.public_key().as_slice())
        .fetch_one(&pool)
        .await
        .expect("legacy agent lookup");
    assert_eq!(legacy_rows, 0, "the legacy signer was never registered");
}

/// A fresh, unregistered, teamless key given in the ENVIRONMENT
/// (`EPIGRAPH_INGEST_AGENT_KEY`) or in a FILE (`--agent-key-file`) is the
/// acting agent: its claims land PRIVATE in its own personal group, and the
/// CLI says so on stderr rather than leave the operator to assume a team.
/// (Before bfc2eff8 this was the no-key default's behaviour.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_teamless_key_from_env_or_file_lands_private_and_says_so(pool: PgPool) {
    let key_file = std::env::temp_dir().join(format!("ingest-key-{}.hex", Uuid::new_v4()));
    for source in ["env", "file"] {
        let signer = AgentSigner::generate();
        let key_hex = hex::encode(signer.secret_key());
        let run = match source {
            "env" => {
                run_cli_with(&pool, |cmd| {
                    cmd.env("EPIGRAPH_INGEST_AGENT_KEY", &key_hex);
                })
                .await
            }
            _ => {
                std::fs::write(&key_file, format!("{key_hex}\n")).expect("write the key file");
                let run = run_cli_with(&pool, |cmd| {
                    cmd.arg("--agent-key-file").arg(&key_file);
                })
                .await;
                let _ = std::fs::remove_file(&key_file);
                run
            }
        };
        assert_eq!(run.code, Some(0), "{source}: {}", run.show());

        let agent: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE public_key = $1")
            .bind(signer.public_key().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|e| panic!("{source}: the key is the acting agent: {e}"));
        let rows = authored(&pool, agent).await;
        assert!(
            rows.len() >= 3,
            "{source}: claims were created: {rows:?}\n{}",
            run.show()
        );
        let personal: Uuid = sqlx::query_scalar(
            "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
        )
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("the agent's personal group");
        for (visibility, owner, kind) in &rows {
            assert_eq!(
                (visibility.as_str(), *owner, kind.as_str()),
                ("group", personal, "personal"),
                "{source}: a teamless agent's default ingest is private, never public: {rows:?}"
            );
        }
        assert_tenancy_line(
            &run,
            "PRIVATE",
            personal,
            Some("no visibility was named and you may write no team, so this is PRIVATE"),
        );
    }
}

/// With no `RUST_LOG`, a failure whose printed text is redacted logs its cause
/// (target `mcp.internal_error`), so the operator can see what failed. The
/// database's DETAIL, which can quote the row, is not logged.
#[sqlx::test(migrations = "../../migrations")]
async fn a_redacted_failure_logs_its_cause_under_the_default_filter(pool: PgPool) {
    for statement in [
        "CREATE FUNCTION public.probe_claim_insert() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
            RAISE EXCEPTION 'the probe trigger stopped the insert' USING DETAIL = NEW.content; \
         END $$",
        "CREATE TRIGGER probe_claim_insert BEFORE INSERT ON claims \
         FOR EACH ROW EXECUTE FUNCTION public.probe_claim_insert()",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect("install the probe trigger");
    }
    let (_, key) = cli_agent(&pool, 0x5e).await;

    // Away from the repository, so no `.env` supplies a filter.
    let run = run_cli_with(&pool, |cmd| {
        cmd.arg("--agent-key")
            .arg(&key)
            .env_remove("RUST_LOG")
            .current_dir(std::env::temp_dir());
    })
    .await;

    assert_ne!(run.code, Some(0), "{}", run.show());
    let logged = run
        .stderr
        .lines()
        .find(|l| l.contains("mcp.internal_error"))
        .unwrap_or_else(|| panic!("no cause was logged\n{}", run.show()));
    assert!(
        logged.contains("ERROR") && logged.contains("the probe trigger stopped the insert"),
        "{logged}"
    );
    let reply = run
        .stderr
        .lines()
        .find(|l| l.contains("ingest_document failed"))
        .unwrap_or_else(|| panic!("no failure was printed\n{}", run.show()));
    assert!(
        !reply.contains("probe trigger"),
        "the printed failure stays redacted: {reply}"
    );
    for text in ["Ingested papers default to", "A default ingest is never"] {
        assert!(
            !run.stderr.contains(text) && !run.stdout.contains(text),
            "claim text was logged: {}",
            run.show()
        );
    }
    assert!(!run.stderr.contains(&key), "the signing key was logged");
}
