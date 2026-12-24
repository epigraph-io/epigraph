//! `epigraph-operator backfill-snapshot-groups` (backlog d5d04461), driven
//! through the real binary against a `#[sqlx::test]` database migrated
//! 001 -> head, as a real NOSUPERUSER maintenance login. Who can read a
//! snapshot is asked of the request path's own readers (migrations 161, 268
//! and 276), on an `epigraph_app` session stamped with the caller.
//!
//! What is pinned: a dry run writes nothing; `--apply` needs the dry run's
//! count and a new manifest, records the listed group on exactly the listed
//! snapshots, and writes one audit row that names no folder; the agent's
//! operator, who writes the group and is no admin, reads the snapshot
//! afterwards and not before; an outsider is refused, a writer of the group
//! included, and so is the operator's view of a group it only reads; a
//! recorded group is reported and never changed; what the list does not cover
//! is printed as admin-only; one line that cannot be applied stops the run.

mod viewer_fixture;

use epigraph_db::{AgentIdentityRepository, AgentRepository, IdentityRegistration, PromptFile};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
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
    /// Exit `code`, with every one of `said` in the output.
    #[track_caller]
    fn expect(&self, code: i32, said: &[&str]) {
        assert_eq!(self.code, code, "{}", self.out);
        for s in said {
            assert!(self.out.contains(s), "{s:?} not in {}", self.out);
        }
    }
}

struct Bench {
    role: String,
    dsn: String,
    dir: PathBuf,
}

impl Bench {
    /// A fresh NOSUPERUSER login, in `epigraph_maintenance` when `member`.
    async fn new(pool: &PgPool, member: bool) -> Self {
        let url = fixture::database_url_for(pool).await;
        let role = format!("snapshot_groups_{}", Uuid::new_v4().simple());
        let of = if member {
            " IN ROLE epigraph_maintenance"
        } else {
            ""
        };
        sqlx::query(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER{of}"
        ))
        .execute(pool)
        .await
        .expect("create role");
        let (scheme, rest) = url.split_once("://").expect("scheme");
        let (_, host) = rest.split_once('@').expect("credentials");
        let dir = std::env::temp_dir().join(&role);
        std::fs::create_dir(&dir).expect("scratch directory");
        Self {
            dsn: format!("{scheme}://{role}:probe-only@{host}"),
            role,
            dir,
        }
    }

    fn manifest(&self) -> String {
        let p = self.dir.join(format!("{}.jsonl", Uuid::new_v4()));
        p.display().to_string()
    }

    fn verb(&self, lines: &[(Uuid, &str, Uuid)], extra: &[&str]) -> Run {
        let list = self.dir.join(format!("{}.tsv", Uuid::new_v4()));
        let text: String = lines
            .iter()
            .map(|(a, f, g)| format!("{a}\t{f}\t{g}\n"))
            .collect();
        std::fs::write(&list, text).expect("list");
        let out = Command::new(BIN)
            .arg("backfill-snapshot-groups")
            .args(["--reason", "past snapshots", "--list"])
            .arg(&list)
            .args(extra)
            .env("RUST_LOG", "warn")
            .env_remove("DATABASE_URL")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env(DSN_ENV, &self.dsn)
            .output()
            .expect("spawn epigraph-operator");
        Run {
            code: out.status.code().unwrap_or(-1),
            out: format!(
                "{}\n--- stderr\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }

    fn apply(&self, lines: &[(Uuid, &str, Uuid)], count: &str, manifest: &str) -> Run {
        self.verb(
            lines,
            &[
                "--apply",
                "--confirm-count",
                count,
                "--manifest-out",
                manifest,
            ],
        )
    }

    async fn done(self, pool: &PgPool) {
        let _ = std::fs::remove_dir_all(&self.dir);
        sqlx::query(&format!("DROP ROLE {}", self.role))
            .execute(pool)
            .await
            .expect("drop role");
    }
}

fn random32() -> [u8; 32] {
    *blake3::hash(Uuid::new_v4().as_bytes()).as_bytes()
}

async fn human(pool: &PgPool) -> Uuid {
    fixture::seed_human_operator(pool, "a person").await.0
}

/// Register a snapshot of identity `key` in `folder`, as the attestor, with
/// `rules of <folder>` as its group file: the agent.
async fn snapshot(pool: &PgPool, key: [u8; 32], folder: &str, group: Option<Uuid>) -> Uuid {
    let reg = IdentityRegistration {
        identity_pubkey: key,
        parent_agent_id: None,
        model: "model-x".into(),
        prompt_hash: blake3::hash(&key).to_hex().to_string(),
        context_key: folder.into(),
        group_id: group,
        signing_pubkey: None,
        parts: BTreeMap::from([(
            "group_claude_md".to_string(),
            PromptFile::Stored(rules(folder)),
        )]),
        in_prompt: json!({"group_claude_md": true}),
        host_meta: json!({}),
    };
    fixture::as_role(pool, "epigraph_identity_attestor", |mut conn| async move {
        let r = AgentIdentityRepository::register(&mut conn, &reg).await;
        (conn, r)
    })
    .await
    .expect("register")
    .agent_id
}

fn rules(folder: &str) -> Vec<u8> {
    format!("rules of {folder}\n").into_bytes()
}

async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_operator(&mut conn, agent, operator).await;
        (conn, r)
    })
    .await
    .expect("link");
}

/// What `who` reads of `agent`'s history, by all three request-path readers:
/// the folders whose snapshot is listed AND whose file is served, or the
/// SQLSTATE of the refusal. The readers must agree.
async fn reads(
    pool: &PgPool,
    who: Uuid,
    agent: Uuid,
    folders: &'static [&'static str],
) -> Result<Vec<String>, String> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        let r = async {
            sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
                .bind(who.to_string())
                .execute(&mut *conn)
                .await?;
            let mut views: Vec<Vec<String>> = Vec::new();
            for sql in [
                "SELECT context_key FROM public.epigraph_agent_prompt_history($1)",
                "SELECT group_folder FROM public.epigraph_agent_prompt_history_meta(\
                        $1, NULL, NULL, NULL, NULL, NULL)",
            ] {
                let rows: Vec<Option<String>> = sqlx::query_scalar(sql)
                    .bind(agent)
                    .fetch_all(&mut *conn)
                    .await?;
                views.push(rows.into_iter().flatten().collect());
            }
            let mut served = Vec::new();
            for f in folders {
                let rows =
                    sqlx::query("SELECT 1 FROM public.epigraph_agent_prompt_history_blob($1, $2)")
                        .bind(agent)
                        .bind(blake3::hash(&rules(f)).as_bytes().as_slice())
                        .fetch_all(&mut *conn)
                        .await?;
                if !rows.is_empty() {
                    served.push((*f).to_string());
                }
            }
            views.push(served);
            for v in &mut views {
                v.sort();
            }
            Ok::<_, sqlx::Error>(views)
        }
        .await;
        sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
            .execute(&mut *conn)
            .await
            .expect("unset principal");
        (conn, r)
    })
    .await
    .map(|views| {
        assert!(
            views.iter().all(|v| *v == views[0]),
            "the three readers disagree: {views:?}"
        );
        views[0].clone()
    })
    .map_err(|e| {
        e.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map_or_else(|| e.to_string(), |c| c.to_string())
    })
}

/// `(folder, group)` of every snapshot, by folder.
async fn groups(pool: &PgPool) -> Vec<(String, Option<Uuid>)> {
    sqlx::query_as("SELECT context_key, group_id FROM agent_prompt_snapshots ORDER BY context_key")
        .fetch_all(pool)
        .await
        .expect("snapshots")
}

async fn trail(pool: &PgPool) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'operator.snapshot_groups_recorded'",
    )
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_groups_operator_reads_the_snapshot_afterwards_and_an_outsider_cannot(pool: PgPool) {
    const ALL: &[&str] = &["f-other", "f-set", "f-team"];
    let operator = human(&pool).await;
    let outsider = human(&pool).await;
    let team_writer = human(&pool).await;
    let admin = human(&pool).await;
    fixture::make_custodian(&pool, admin).await;
    let team = fixture::verb_team_group(&pool, "the team", operator).await;
    fixture::verb_team_group_add(&pool, team, team_writer, "writer").await;
    let key = random32();
    let agent = snapshot(&pool, key, "f-team", None).await;
    snapshot(&pool, key, "f-set", Some(team)).await;
    snapshot(&pool, key, "f-other", None).await;
    link(&pool, agent, operator).await;
    let first = vec![
        ("f-other".to_string(), None),
        ("f-set".to_string(), Some(team)),
        ("f-team".to_string(), None),
    ];
    assert_eq!(groups(&pool).await, first, "PREMISE");
    assert_eq!(
        reads(&pool, operator, agent, ALL).await,
        Ok(vec!["f-set".to_string()]),
        "PREMISE: a group-less snapshot is not the operator's to read"
    );

    let bench = Bench::new(&pool, true).await;
    let list = [(agent, "f-team", team)];
    bench.verb(&list, &[]).expect(
        0,
        &[
            "DRY RUN: backfill-snapshot-groups: 1 snapshot(s) to set, 0 already set, 0 line(s) \
             refused, 1 left admin-only",
            &format!("operator={operator}\toperator_will_read=yes"),
            "folder=\"f-other\"\tnot covered by the list",
            "IRREVERSIBLE",
            "--confirm-count 1",
        ],
    );
    let m = bench.manifest();
    for (extra, why) in [
        (vec!["--apply", "--manifest-out", &m], "--confirm-count"),
        (vec!["--apply", "--confirm-count", "1"], "--manifest-out"),
    ] {
        bench.verb(&list, &extra).expect(1, &[why]);
    }
    bench
        .apply(&list, "2", &m)
        .expect(1, &["does not match the 1 snapshot(s)"]);
    assert_eq!(groups(&pool).await, first, "nothing written yet");
    assert!(trail(&pool).await.is_empty());
    assert!(!Path::new(&m).exists());

    bench
        .apply(&list, "1", &m)
        .expect(0, &["APPLIED: backfill-snapshot-groups: 1 snapshot(s)"]);
    assert_eq!(
        groups(&pool).await,
        [
            ("f-other".to_string(), None),
            ("f-set".to_string(), Some(team)),
            ("f-team".to_string(), Some(team)),
        ]
    );
    let rows = trail(&pool).await;
    assert_eq!(rows.len(), 1, "one audit row per run");
    assert_eq!(rows[0]["count"], 1);
    assert_eq!(rows[0]["snapshots"][0]["group"], json!(team));
    assert_eq!(rows[0]["operator"]["session_user"], json!(bench.role));
    let record = std::fs::read_to_string(&m).expect("manifest");
    assert_eq!(record.lines().count(), 2, "{record}");
    assert!(
        !rows[0].to_string().contains("f-team") && !record.contains("f-team"),
        "a folder name is not copied out of the snapshot"
    );

    // The proof: the operator, no admin, reads it by all three readers.
    let is_admin: bool = sqlx::query_scalar("SELECT public.epigraph_is_instance_admin($1)")
        .bind(operator)
        .fetch_one(&pool)
        .await
        .expect("is_instance_admin");
    assert!(!is_admin, "PREMISE: the operator is no admin");
    assert_eq!(
        reads(&pool, operator, agent, ALL).await,
        Ok(vec!["f-set".to_string(), "f-team".to_string()])
    );
    for who in [outsider, team_writer] {
        assert_eq!(
            reads(&pool, who, agent, ALL).await,
            Err("AID06".to_string()),
            "not the agent's operator"
        );
    }
    assert_eq!(
        reads(&pool, admin, agent, ALL).await.map(|v| v.len()),
        Ok(3),
        "CONTROL: an admin reads all three"
    );
    bench.done(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_group_is_reported_and_never_changed(pool: PgPool) {
    let operator = human(&pool).await;
    let other_admin = human(&pool).await;
    let team = fixture::verb_team_group(&pool, "the team", operator).await;
    let other = fixture::verb_team_group(&pool, "another team", other_admin).await;
    fixture::verb_team_group_add(&pool, other, operator, "reader").await;
    let key = random32();
    let agent = snapshot(&pool, key, "f-set", Some(team)).await;
    snapshot(&pool, key, "f-read", None).await;
    link(&pool, agent, operator).await;
    let bench = Bench::new(&pool, true).await;

    // The recorded one keeps its group beside a line that is applied; and the
    // group the operator only READS does not let it read the snapshot.
    let list = [(agent, "f-set", other), (agent, "f-read", other)];
    bench.apply(&list, "1", &bench.manifest()).expect(
        0,
        &[
            "1 snapshot(s) to set, 1 already set",
            &format!("group={team} (NOT the listed group)\tnot changed"),
            "operator_will_read=no",
        ],
    );
    assert_eq!(
        groups(&pool).await,
        [
            ("f-read".to_string(), Some(other)),
            ("f-set".to_string(), Some(team)),
        ]
    );
    assert_eq!(
        reads(&pool, operator, agent, &["f-read", "f-set"]).await,
        Ok(vec!["f-set".to_string()])
    );

    // A second run has nothing to do and writes nothing.
    bench
        .apply(&list, "0", &bench.manifest())
        .expect(0, &["0 snapshot(s) to set, 2 already set", "nothing to do"]);
    assert_eq!(trail(&pool).await.len(), 1);
    bench.done(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_line_that_cannot_be_applied_stops_the_whole_run(pool: PgPool) {
    let operator = human(&pool).await;
    let team = fixture::verb_team_group(&pool, "the team", operator).await;
    let agent = snapshot(&pool, random32(), "f-team", None).await;
    let elsewhere = snapshot(&pool, random32(), "f-two", None).await;
    let world = fixture::world_group(&pool).await;
    let bench = Bench::new(&pool, true).await;
    for (bad, why) in [
        ((elsewhere, "f-two", Uuid::new_v4()), "no group has this id"),
        ((elsewhere, "f-two", world), "world and seed groups"),
        (
            (elsewhere, "f-team", team),
            "no snapshot of this agent in this folder",
        ),
    ] {
        let m = bench.manifest();
        for count in ["1", "2"] {
            bench
                .apply(&[(agent, "f-team", team), bad], count, &m)
                .expect(3, &["REFUSED", why, "nothing was written"]);
        }
        assert!(!Path::new(&m).exists(), "{why}");
    }

    let outsider = Bench::new(&pool, false).await;
    outsider
        .apply(&[(agent, "f-team", team)], "1", &outsider.manifest())
        .expect(1, &["epigraph_maintenance"]);
    assert!(groups(&pool).await.iter().all(|(_, g)| g.is_none()));
    assert!(trail(&pool).await.is_empty());
    outsider.done(&pool).await;
    bench.done(&pool).await;
}
