//! `epigraph-operator retype-agents` (backlog 9d4673a0), driven through the
//! real binary against a `#[sqlx::test]` database migrated 001 -> head, as a
//! real NOSUPERUSER maintenance login.
//!
//! What is pinned: the dry run prints each agent and writes nothing; `--apply`
//! needs the dry run's count and digest and a new manifest, retypes exactly
//! the listed agents and writes one audit row; one listed agent that is a
//! person by any record, or is typed anything but `human`, or is unknown,
//! stops the whole run; a legacy fleet parent is marked; the reversal restores
//! exactly the recorded agents, holds one retyped since, and a repeat changes
//! nothing; a login outside `epigraph_maintenance` is refused.

mod viewer_fixture;

use sqlx::{Connection, PgPool, Row};
use std::path::PathBuf;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

struct Run {
    code: i32,
    out: String,
}

impl Run {
    #[track_caller]
    fn expect(&self, code: i32, said: &[&str]) {
        assert_eq!(self.code, code, "{}", self.out);
        for s in said {
            assert!(self.out.contains(s), "{s:?} not in\n{}", self.out);
        }
    }
}

/// A login, a scratch directory, and the verb.
struct Bench {
    role: String,
    dsn: String,
    dir: PathBuf,
}

impl Bench {
    /// A fresh NOSUPERUSER login in `parent`.
    async fn new(pool: &PgPool, parent: &str) -> Self {
        let url = fixture::database_url_for(pool).await;
        let role = format!("retype_{}", Uuid::new_v4().simple());
        sqlx::query(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE {parent}"
        ))
        .execute(pool)
        .await
        .expect("create role");
        let (scheme, rest) = url.split_once("://").expect("scheme");
        let (_, host) = rest.split_once('@').expect("credentials");
        let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(&role);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        Self {
            dsn: format!("{scheme}://{role}:probe-only@{host}"),
            role,
            dir,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(["retype-agents", "--reason", "type repair"])
            .args(args)
            .env("RUST_LOG", "warn")
            .env_remove("DATABASE_URL")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env(DSN_ENV, &self.dsn);
        cmd
    }

    fn verb(&self, args: &[&str]) -> Run {
        let out = self
            .command(args)
            .output()
            .expect("spawn epigraph-operator");
        Run {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
        }
    }

    fn path(&self, ext: &str) -> String {
        let p = self.dir.join(format!("{}.{ext}", Uuid::new_v4()));
        p.display().to_string()
    }

    fn retype(&self, agents: &[Uuid], to: &str, extra: &[&str]) -> Run {
        let list = self.path("txt");
        let text: String = agents.iter().map(|a| format!("{a}\n")).collect();
        std::fs::write(&list, format!("# agents\n{text}")).expect("list");
        let mut args = vec!["--agents-file", &list, "--to", to];
        args.extend(extra);
        self.verb(&args)
    }

    /// The digest a dry run prints.
    fn plan(&self, agents: &[Uuid], to: &str) -> String {
        let r = self.retype(agents, to, &[]);
        r.expect(0, &["DRY RUN", "--confirm-plan "]);
        let (_, d) = r.out.split_once("--confirm-plan ").expect("digest");
        d.split_whitespace().next().expect("digest").to_string()
    }

    fn apply(&self, agents: &[Uuid], to: &str, count: &str, plan: &str) -> (Run, String) {
        let m = self.path("jsonl");
        let r = self.retype(
            agents,
            to,
            &[
                "--apply",
                "--confirm-count",
                count,
                "--confirm-plan",
                plan,
                "--manifest-out",
                &m,
            ],
        );
        (r, m)
    }

    /// What the candidate query of docs/deploy.md lists, run as this login.
    async fn candidates(&self) -> Vec<Uuid> {
        let doc = include_str!("../../../docs/deploy.md");
        let (_, at) = doc
            .split_once("**Retyping software agents stored as `human`")
            .expect("the section");
        let (_, sql) = at.split_once("```sql\n").expect("the query");
        let (sql, _) = sql.split_once("```").expect("its end");
        let mut conn = sqlx::PgConnection::connect(&self.dsn)
            .await
            .expect("connect");
        let rows = sqlx::query(sql).fetch_all(&mut conn).await.expect("run it");
        conn.close().await.expect("close");
        rows.iter().map(|r| r.get("id")).collect()
    }

    async fn done(self, pool: &PgPool) {
        let _ = std::fs::remove_dir_all(&self.dir);
        sqlx::query(&format!("DROP ROLE {}", self.role))
            .execute(pool)
            .await
            .expect("drop role");
    }
}

/// An agent as the untyped create leaves it (`human` by default), or of `kind`.
async fn agent(pool: &PgPool, name: &str, kind: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, display_name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(id.as_bytes().repeat(2))
        .bind(name)
        .execute(pool)
        .await
        .expect("agent");
    if let Some(kind) = kind {
        set_type(pool, id, kind).await;
    }
    id
}

async fn set_type(pool: &PgPool, id: Uuid, kind: &str) {
    sqlx::query("UPDATE agents SET agent_type = $2 WHERE id = $1")
        .bind(id)
        .bind(kind)
        .execute(pool)
        .await
        .expect("set the type");
}

/// Take away the human client of a fixture operator, which the guard on
/// `oauth_clients` refuses to an ordinary write, so that only the record under
/// test names the agent.
async fn unlink_clients(pool: &PgPool, agent: Uuid) {
    for sql in [
        "ALTER TABLE oauth_clients DISABLE TRIGGER USER".to_string(),
        format!("UPDATE oauth_clients SET agent_id = NULL WHERE agent_id = '{agent}'"),
        "ALTER TABLE oauth_clients ENABLE TRIGGER USER".to_string(),
    ] {
        sqlx::query(&sql).execute(pool).await.expect("unlink");
    }
}

async fn types(pool: &PgPool, ids: &[Uuid]) -> Vec<String> {
    let mut out = Vec::new();
    for id in ids {
        out.push(
            sqlx::query_scalar("SELECT agent_type::text FROM agents WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("type"),
        );
    }
    out
}

async fn events(pool: &PgPool) -> Vec<(String, serde_json::Value)> {
    sqlx::query_as(
        "SELECT event_type::text, details FROM security_events \
          WHERE event_type IN ('agent.types_changed', 'agent.types_restored') ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .expect("events")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_writes_nothing_and_an_apply_changes_the_list_and_can_be_undone(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_maintenance").await;
    let one = agent(&pool, "signer one\nREFUSED\tforged", None).await;
    let two = agent(&pool, "signer two", None).await;
    let done = agent(&pool, "typed already", Some("software_agent")).await;
    let bystander = agent(&pool, "not listed", None).await;
    let all = [one, two, done, bystander];
    let list = [one, two, done];
    assert_eq!(
        types(&pool, &all).await,
        ["human", "human", "software_agent", "human"],
        "CALIBRATION: an untyped create is `human`"
    );

    let dry = b.retype(&list, "software_agent", &[]);
    dry.expect(
        0,
        &[
            "DRY RUN",
            "2 agent(s) to change (0 LEGACY-PARENT), 1 unchanged, 0 refused",
            "human -> software_agent",
            &format!("UNCHANGED\t{done}"),
        ],
    );
    assert!(
        !dry.out.lines().any(|l| l.starts_with("REFUSED")),
        "a display name cannot forge a line:\n{}",
        dry.out
    );
    assert_eq!(types(&pool, &[one, two]).await, ["human", "human"]);
    assert!(events(&pool).await.is_empty(), "a dry run writes no event");

    // Neither another count, nor the digest of another list or type.
    let plan = b.plan(&list, "software_agent");
    let (r, _) = b.apply(&list, "software_agent", "3", &plan);
    r.expect(1, &["--confirm-count 3 does not match the 2"]);
    let (r, _) = b.apply(&list, "llm", "2", &plan);
    assert_eq!(r.code, 3, "a software_agent row is not made llm: {}", r.out);
    let (r, _) = b.apply(&[one, two], "llm", "2", &plan);
    r.expect(1, &["--confirm-plan is not the digest"]);
    let (r, _) = b.apply(&[one, bystander], "software_agent", "2", &plan);
    r.expect(1, &["--confirm-plan is not the digest"]);
    b.retype(&list, "software_agent", &["--apply"])
        .expect(1, &["--confirm-count"]);
    assert_eq!(types(&pool, &[one, two]).await, ["human", "human"]);
    assert!(events(&pool).await.is_empty());

    let (r, manifest) = b.apply(&list, "software_agent", "2", &plan);
    r.expect(0, &["APPLIED"]);
    assert_eq!(
        types(&pool, &all).await,
        [
            "software_agent",
            "software_agent",
            "software_agent",
            "human"
        ],
        "exactly the listed agents"
    );
    let log = events(&pool).await;
    assert_eq!(log.len(), 1, "one audit row per run");
    assert_eq!(log[0].0, "agent.types_changed");
    assert_eq!(log[0].1["count"], 2);
    assert_eq!(log[0].1["reason"], "type repair");
    assert_eq!(log[0].1["operator"]["session_user"], b.role.as_str());

    // The reversal: a dry run, then a hold on the one retyped since.
    set_type(&pool, two, "llm").await;
    let undo = ["--reverse", "--manifest", manifest.as_str()];
    b.verb(&undo)
        .expect(3, &["DRY RUN", &format!("RESTORED\t{one}")]);
    assert_eq!(types(&pool, &[one]).await, ["software_agent"]);
    let undo = [&undo[..], &["--apply"]].concat();
    b.verb(&undo).expect(
        3,
        &[
            "APPLIED",
            &format!("RESTORED\t{one}"),
            &format!("HELD\t{two}"),
        ],
    );
    assert_eq!(
        types(&pool, &all).await,
        ["human", "llm", "software_agent", "human"]
    );
    b.verb(&undo)
        .expect(3, &["NOTHING WRITTEN", &format!("ALREADY\t{one}")]);
    let log = events(&pool).await;
    assert_eq!(log.len(), 2, "the repeat writes no event");
    assert_eq!(log[1].0, "agent.types_restored");
    assert!(log[1].1["reverses"].is_string());
    b.done(&pool).await;
}

/// The reversal leaves alone an agent that anything changed after the run: a
/// role attachment, another write, or a newer run of the verb. A manifest whose
/// run is not on record is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_leaves_alone_what_changed_after_the_run(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_maintenance").await;
    let attached = agent(&pool, "attached", None).await;
    let renamed = agent(&pool, "renamed", None).await;
    let again = agent(&pool, "again", None).await;
    let still = agent(&pool, "still", None).await;
    let all = [attached, renamed, again, still];
    let plan = b.plan(&all, "software_agent");
    let (r, first) = b.apply(&all, "software_agent", "4", &plan);
    r.expect(0, &["APPLIED"]);

    let undo = |manifest: &str| b.verb(&["--reverse", "--manifest", manifest, "--apply"]);
    // A manifest naming a run that is not on record.
    let text = std::fs::read_to_string(&first).expect("manifest");
    let header: serde_json::Value =
        serde_json::from_str(text.lines().next().expect("header")).expect("json");
    let audit = header["audit_event_id"].as_str().expect("audit id");
    let other = b.path("jsonl");
    std::fs::write(&other, text.replace(audit, &Uuid::new_v4().to_string())).expect("write");
    undo(&other).expect(1, &["no run is on record"]);
    assert_eq!(types(&pool, &all).await, ["software_agent"; 4]);

    sqlx::query(
        "INSERT INTO role_agents (role, agent_id, reason) \
         SELECT key, $1, 'test' FROM platform_roles ORDER BY key LIMIT 1",
    )
    .bind(attached)
    .execute(&pool)
    .await
    .expect("attach");
    sqlx::query("UPDATE agents SET display_name = 'new name' WHERE id = $1")
        .bind(renamed)
        .execute(&pool)
        .await
        .expect("rename");
    // `again` is put back and retyped by a newer run.
    set_type(&pool, again, "human").await;
    let plan = b.plan(&[again], "software_agent");
    let (r, second) = b.apply(&[again], "software_agent", "1", &plan);
    r.expect(0, &["APPLIED"]);

    undo(&first).expect(
        3,
        &[
            "1 of 4 agent(s) restored",
            &format!("HELD\t{attached}\tattached to a role since the run"),
            &format!("HELD\t{renamed}\tchanged since the run"),
            &format!("HELD\t{again}\tchanged since the run"),
            &format!("RESTORED\t{still}"),
        ],
    );
    assert_eq!(
        types(&pool, &all).await,
        [
            "software_agent",
            "software_agent",
            "software_agent",
            "human"
        ]
    );
    undo(&second).expect(0, &[&format!("RESTORED\t{again}")]);
    b.done(&pool).await;
}

/// Each record of a person refuses the agent, and one refusal stops the run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_or_a_typed_agent_stops_the_whole_run(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_maintenance").await;
    let software = agent(&pool, "software", None).await;

    let operator = agent(&pool, "an operator", None).await;
    fixture::make_human_operator(&pool, operator).await;
    // The registry row alone: its human client is gone.
    unlink_clients(&pool, operator).await;
    let signed_in = agent(&pool, "signed in", None).await;
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, 'a person', 'human', ARRAY['claims:read'], ARRAY['claims:read'], \
                 'revoked', $2)",
    )
    .bind(format!("person-{signed_in}"))
    .bind(signed_in)
    .execute(&pool)
    .await
    .expect("human client");
    // As `forget_convention` makes it: keyed by the client, not linked to it.
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, status) \
         VALUES ('a-person', 'a person', 'human', ARRAY['claims:read'], 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("human client");
    let stand_in = agent(&pool, &format!("principal:{client}"), None).await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(stand_in)
        .bind(client.as_bytes().repeat(2))
        .execute(&pool)
        .await
        .expect("the client's key");
    let principal = agent(&pool, "principal", None).await;
    sqlx::query("UPDATE agents SET labels = ARRAY['oauth-principal'] WHERE id = $1")
        .bind(principal)
        .execute(&pool)
        .await
        .expect("label");
    let orcid = agent(&pool, "orcid", None).await;
    sqlx::query("UPDATE agents SET orcid = '0000-0002-1825-0097' WHERE id = $1")
        .bind(orcid)
        .execute(&pool)
        .await
        .expect("orcid");
    let author = agent(&pool, "author", None).await;
    sqlx::query(
        "WITH p AS (INSERT INTO papers (doi, title) VALUES ('10.5555/retype', 't') RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT $1, 'agent', p.id, 'paper', 'authored' FROM p",
    )
    .bind(author)
    .execute(&pool)
    .await
    .expect("authored");
    // Its papers went to the author it was merged into, and it has no ORCID.
    let merged = agent(&pool, "merged away", None).await;
    sqlx::query(
        "INSERT INTO agent_merges \
             (act, basis, merged_agent_id, merged_into, old_scoped_name_key, \
              retired_scoped_name_key, from_group_id, reason, moved_edges, closed_edges, \
              retired_edges, rewritten_records, moved_identity_links, disagreements) \
         VALUES ('named', 'named', $1, $2, '\\x00', '\\x01', gen_random_uuid(), 'same person', \
                 '[]', '[]', '[]', '[]', '[]', '[]')",
    )
    .bind(merged)
    .bind(author)
    .execute(&pool)
    .await
    .expect("merged");
    let role = agent(&pool, "a role", Some("role")).await;
    let unknown = Uuid::new_v4();

    for (id, why) in [
        (operator, "a registered human operator"),
        (signed_in, "a human OAuth client names it"),
        (stand_in, "it stands for a human OAuth client"),
        (principal, "the principal of a person's sign-in"),
        (orcid, "it has an ORCID"),
        (author, "it is an author of a paper"),
        (merged, "it was merged into another author"),
        (role, "only a \"human\" row is retyped"),
        (unknown, "no agent has this id"),
    ] {
        b.retype(&[software, id], "software_agent", &[]).expect(
            3,
            &[
                "1 refused",
                &format!("REFUSED\t{id}\t"),
                why,
                "nothing was written",
            ],
        );
        let (r, manifest) = b.apply(&[software, id], "software_agent", "1", "0");
        r.expect(3, &["NOTHING WRITTEN"]);
        assert!(!std::path::Path::new(&manifest).exists(), "{why}");
    }
    assert_eq!(
        types(
            &pool,
            &[software, operator, signed_in, principal, orcid, author, role]
        )
        .await,
        ["human", "human", "human", "human", "human", "human", "role"]
    );
    assert!(events(&pool).await.is_empty());
    assert_eq!(types(&pool, &[stand_in, merged]).await, ["human"; 2]);
    let listed = b.candidates().await;
    assert!(listed.contains(&software), "the runbook lists it");
    for id in [
        operator, signed_in, stand_in, principal, orcid, author, merged, role,
    ] {
        assert!(!listed.contains(&id), "the runbook lists a refused {id}");
    }
    b.done(&pool).await;
}

/// The operator an operator link names is a person; the linked agent is a
/// legacy fleet parent while it is `human` with its backfilled key, and says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_refuses_its_operator_and_marks_a_legacy_parent(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_maintenance").await;
    let (operator, group) = fixture::seed_human_operator(&pool, "retype-operator").await;
    set_type(&pool, operator, "human").await;
    let fleet = agent(&pool, "fleet", None).await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(fleet)
    .bind(operator)
    .bind(group)
    .execute(&pool)
    .await
    .expect("link");
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status) \
         SELECT id, public_key, 'identity-legacy', 'active' FROM agents WHERE id = $1 \
         ON CONFLICT DO NOTHING",
    )
    .bind(fleet)
    .execute(&pool)
    .await
    .expect("legacy key");
    let is_parent: bool = sqlx::query_scalar("SELECT public.epigraph_is_legacy_fleet_parent($1)")
        .bind(fleet)
        .fetch_one(&pool)
        .await
        .expect("the rule");
    assert!(is_parent, "PREMISE: a legacy fleet parent");

    // With no model on record it could not be named as a parent afterwards.
    b.retype(&[fleet], "llm", &[]).expect(
        3,
        &[
            &format!("REFUSED\t{fleet}\t\"fleet\"\t"),
            "a legacy fleet parent with no llm_model",
        ],
    );
    assert!(!b.candidates().await.contains(&fleet));
    sqlx::query("UPDATE agents SET properties = '{\"llm_model\": \"m\"}' WHERE id = $1")
        .bind(fleet)
        .execute(&pool)
        .await
        .expect("name the model");
    b.retype(&[fleet], "llm", &[]).expect(
        0,
        &["(1 LEGACY-PARENT)", "\tLEGACY-PARENT", "record it first"],
    );
    assert!(b.candidates().await.contains(&fleet));

    // The digest covers the mark: without its legacy key the agent is still
    // retyped, and the plan that showed the mark no longer confirms it.
    let plan = b.plan(&[fleet], "llm");
    sqlx::query("DELETE FROM agent_keys WHERE agent_id = $1")
        .bind(fleet)
        .execute(&pool)
        .await
        .expect("drop the legacy key");
    b.retype(&[fleet], "llm", &[])
        .expect(0, &["1 agent(s) to change (0 LEGACY-PARENT)"]);
    let (r, _) = b.apply(&[fleet], "llm", "1", &plan);
    r.expect(1, &["--confirm-plan is not the digest"]);
    assert_eq!(types(&pool, &[fleet]).await, ["human"]);

    // The link alone refuses its operator: the registry row and client go.
    sqlx::query("ALTER TABLE human_operators DISABLE TRIGGER USER")
        .execute(&pool)
        .await
        .expect("disable");
    sqlx::query("DELETE FROM human_operators WHERE agent_id = $1")
        .bind(operator)
        .execute(&pool)
        .await
        .expect("unregister");
    unlink_clients(&pool, operator).await;
    b.retype(&[operator], "llm", &[])
        .expect(3, &["an operator link names it as the operator"]);
    assert!(!b.candidates().await.contains(&operator));
    b.done(&pool).await;
}

/// Whether `role`'s session comes to wait on a lock of this kind, within 4 s.
async fn waits_on(pool: &PgPool, role: &str, wait_event: &str) -> bool {
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE usename = $1 AND wait_event_type = 'Lock' \
                               AND wait_event = $2)",
        )
        .bind(role)
        .bind(wait_event)
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// The listed rows are locked before they are read: a record of a person that
/// another transaction is writing when the run starts is seen, not missed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_in_progress_is_waited_for_and_seen(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_maintenance").await;
    let id = agent(&pool, "software so far", None).await;
    let plan = b.plan(&[id], "software_agent");
    let (list, manifest) = (b.path("txt"), b.path("jsonl"));
    std::fs::write(&list, id.to_string()).expect("list");

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("UPDATE agents SET orcid = '0000-0002-1825-0097' WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect("orcid");
    let child = b
        .command(&["--agents-file", &list, "--to", "software_agent", "--apply"])
        .args(["--confirm-count", "1", "--confirm-plan", &plan])
        .args(["--manifest-out", &manifest])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epigraph-operator");
    let waiting = waits_on(&pool, &b.role, "transactionid").await;
    tx.commit().await.expect("commit");
    let out = child.wait_with_output().expect("wait");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(waiting, "PREMISE: the run waited for the row");
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(said.contains("it has an ORCID"), "{said}");
    assert_eq!(types(&pool, &[id]).await, ["human"]);
    b.done(&pool).await;
}

/// The reversal waits for a role attachment in progress and then sees it. An
/// attachment takes two advisory locks, so each is also held alone here: the
/// reversal waits on both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_waits_for_an_attachment_in_progress(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_maintenance").await;
    let id = agent(&pool, "about to be attached", None).await;
    let plan = b.plan(&[id], "software_agent");
    let (r, manifest) = b.apply(&[id], "software_agent", "1", &plan);
    r.expect(0, &["APPLIED"]);
    let undo = |extra: &[&str]| {
        b.command(&["--reverse", "--manifest", &manifest])
            .args(extra)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn epigraph-operator")
    };

    for lock in ["epigraph.operator_links", "epigraph.role_agents"] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(lock)
            .execute(&mut *tx)
            .await
            .expect("hold one lock");
        let child = undo(&[]);
        let waited = waits_on(&pool, &b.role, "advisory").await;
        tx.commit().await.expect("commit");
        let out = child.wait_with_output().expect("wait");
        assert!(waited, "the reversal does not wait on {lock}");
        assert_eq!(out.status.code(), Some(0), "a dry run once {lock} is free");
    }

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO role_agents (role, agent_id, reason) \
         SELECT key, $1, 'test' FROM platform_roles ORDER BY key LIMIT 1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("attach");
    let child = undo(&["--apply"]);
    let waited = waits_on(&pool, &b.role, "advisory").await;
    tx.commit().await.expect("commit");
    let out = child.wait_with_output().expect("wait");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        waited,
        "the reversal does not wait for the attachment: {said}"
    );
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(said.contains("attached to a role since the run"), "{said}");
    assert_eq!(types(&pool, &[id]).await, ["software_agent"]);
    b.done(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_login_outside_maintenance_is_refused(pool: PgPool) {
    let b = Bench::new(&pool, "epigraph_app").await;
    let id = agent(&pool, "software", None).await;
    let r = b.retype(&[id], "llm", &[]);
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.out.contains("epigraph_maintenance"), "{}", r.out);
    assert!(!r.out.contains("DRY RUN"), "{}", r.out);
    b.done(&pool).await;
}

/// `human` is not a type the forward run stores: only a reversal restores it.
#[test]
fn only_a_software_type_is_accepted() {
    for to in ["human", "role", "system", ""] {
        let out = Command::new(BIN)
            .args(["retype-agents", "--agents-file", "x", "--reason", "r"])
            .args(["--to", to])
            .env_remove("DATABASE_URL")
            .env_remove(DSN_ENV)
            .output()
            .expect("spawn epigraph-operator");
        assert_eq!(out.status.code(), Some(2), "{to:?}");
    }
}
