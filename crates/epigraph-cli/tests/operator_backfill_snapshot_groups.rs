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
//! A line whose folder has another group, recorded under any agent or given by
//! another line, or that gives the snapshot no reader, is refused unless its flag is given, and
//! the audit row names the flags; a reader or another group that changed since the dry
//! run stops the apply.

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

    /// The digest a dry run with these flags prints; `any` when it refuses.
    fn plan(&self, lines: &[(Uuid, &str, Uuid)], flags: &[&str]) -> String {
        let out = self.verb(lines, flags).out;
        let d = out.split_once("--confirm-plan ").map_or("any", |x| x.1);
        d.split_whitespace().next().expect("digest").to_string()
    }

    /// `--apply` with this count and the digest of a dry run just made.
    fn apply(
        &self,
        lines: &[(Uuid, &str, Uuid)],
        flags: &[&str],
        count: &str,
        manifest: &str,
    ) -> Run {
        let plan = self.plan(lines, flags);
        self.apply_plan(lines, flags, count, &plan, manifest)
    }

    fn apply_plan(
        &self,
        lines: &[(Uuid, &str, Uuid)],
        flags: &[&str],
        count: &str,
        plan: &str,
        manifest: &str,
    ) -> Run {
        let args = ["--apply", "--confirm-count", count, "--confirm-plan", plan];
        self.verb(
            lines,
            &[flags, &args[..], &["--manifest-out", manifest][..]].concat(),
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
    snapshot_of(pool, key, folder, group, rules(folder)).await
}

/// [`snapshot`] of the state whose group file is `file`.
async fn snapshot_of(
    pool: &PgPool,
    key: [u8; 32],
    folder: &str,
    group: Option<Uuid>,
    file: Vec<u8>,
) -> Uuid {
    let reg = IdentityRegistration {
        identity_pubkey: key,
        parent_agent_id: None,
        model: "model-x".into(),
        prompt_hash: blake3::hash(&key).to_hex().to_string(),
        context_key: folder.into(),
        group_id: group,
        signing_pubkey: None,
        parts: BTreeMap::from([("group_claude_md".to_string(), PromptFile::Stored(file))]),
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

/// Whether `who` is served `file` from `agent`'s history.
async fn served(pool: &PgPool, who: Uuid, agent: Uuid, file: &[u8]) -> bool {
    let key = blake3::hash(file);
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
            .bind(who.to_string())
            .execute(&mut *conn)
            .await
            .expect("set principal");
        let r = sqlx::query("SELECT 1 FROM public.epigraph_agent_prompt_history_blob($1, $2)")
            .bind(agent)
            .bind(key.as_bytes().as_slice())
            .fetch_all(&mut *conn)
            .await;
        sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
            .execute(&mut *conn)
            .await
            .expect("unset principal");
        (conn, r)
    })
    .await
    .is_ok_and(|rows| !rows.is_empty())
}

/// The two flags of a manifest's header.
fn manifest_flags(path: &str) -> [Value; 2] {
    let text = std::fs::read_to_string(path).expect("manifest");
    let h: Value = serde_json::from_str(text.lines().next().expect("header")).expect("JSON");
    [
        h["allow_group_mismatch"].clone(),
        h["allow_unreadable"].clone(),
    ]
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
            "\"the team\" kind=team",
            "folder=\"f-other\"\tnot covered by the list",
            "IRREVERSIBLE",
            "--confirm-count 1",
        ],
    );
    let m = bench.manifest();
    for (extra, why) in [
        (vec!["--apply", "--manifest-out", &m], "--confirm-count"),
        (
            vec!["--apply", "--confirm-count", "1", "--manifest-out", &m],
            "--confirm-plan",
        ),
        (
            vec!["--apply", "--confirm-count", "1", "--confirm-plan", "x"],
            "--manifest-out",
        ),
    ] {
        bench.verb(&list, &extra).expect(1, &[why]);
    }
    bench
        .apply(&list, &[], "2", &m)
        .expect(1, &["does not match the 1 snapshot(s)"]);
    assert_eq!(groups(&pool).await, first, "nothing written yet");
    assert!(trail(&pool).await.is_empty());
    assert!(!Path::new(&m).exists());

    bench
        .apply(&list, &[], "1", &m)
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
    for flag in ["allow_group_mismatch", "allow_unreadable"] {
        assert_eq!(rows[0][flag], false, "{flag}");
    }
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
    let flags = ["--allow-group-mismatch", "--allow-unreadable"];
    bench.apply(&list, &flags, "1", &bench.manifest()).expect(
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
        .apply_plan(
            &list,
            &flags,
            "0",
            &blake3::hash(b"").to_hex()[..16],
            &bench.manifest(),
        )
        .expect(
            0,
            &[
                "NOTHING WRITTEN: backfill-snapshot-groups: 0 snapshot(s) to set, 2 already set",
                "nothing to do",
            ],
        );
    assert_eq!(trail(&pool).await.len(), 1);
    bench.done(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_line_that_cannot_be_applied_stops_the_whole_run(pool: PgPool) {
    let operator = human(&pool).await;
    let team = fixture::verb_team_group(&pool, "the team", operator).await;
    let agent = snapshot(&pool, random32(), "f-team", None).await;
    let elsewhere = snapshot(&pool, random32(), "f-two", None).await;
    link(&pool, agent, operator).await;
    link(&pool, elsewhere, operator).await;
    let closed = fixture::verb_team_group(&pool, "a closed team", operator).await;
    sqlx::query("UPDATE groups SET status = 'suspended' WHERE id = $1")
        .bind(closed)
        .execute(&pool)
        .await
        .expect("suspend the group");
    let world = fixture::world_group(&pool).await;
    let bench = Bench::new(&pool, true).await;
    for (bad, why) in [
        ((elsewhere, "f-two", Uuid::new_v4()), "no group has this id"),
        ((elsewhere, "f-two", world), "world and seed groups"),
        (
            (elsewhere, "f-two", Uuid::from_u128(0xdead)),
            "world and seed groups",
        ),
        (
            (elsewhere, "f-two", closed),
            "the group is suspended, not active",
        ),
        (
            (elsewhere, "f-team", team),
            "no snapshot of this agent in this folder",
        ),
    ] {
        let m = bench.manifest();
        for count in ["1", "2"] {
            bench
                .apply(&[(agent, "f-team", team), bad], &[], count, &m)
                .expect(
                    3,
                    &[
                        "NOTHING WRITTEN: backfill-snapshot-groups",
                        "REFUSED",
                        why,
                        "nothing was written",
                    ],
                );
        }
        assert!(!Path::new(&m).exists(), "{why}");
    }

    let outsider = Bench::new(&pool, false).await;
    outsider
        .apply(&[(agent, "f-team", team)], &[], "1", &outsider.manifest())
        .expect(1, &["epigraph_maintenance"]);
    assert!(groups(&pool).await.iter().all(|(_, g)| g.is_none()));
    assert!(trail(&pool).await.is_empty());
    outsider.done(&pool).await;
    bench.done(&pool).await;
}

/// The usual shape: the host recorded the group of the newer state, the older
/// has none. The recorded group is the best evidence of the older one's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_line_may_not_contradict_the_group_recorded_for_the_folder(pool: PgPool) {
    let operator = human(&pool).await;
    let other = human(&pool).await;
    let recorded = fixture::verb_team_group(&pool, "the recorded team", other).await;
    let listed = fixture::verb_team_group(&pool, "the listed team", operator).await;
    let key = random32();
    let (older, newer) = (b"older rules".to_vec(), b"newer rules".to_vec());
    let agent = snapshot_of(&pool, key, "f", None, older.clone()).await;
    snapshot_of(&pool, key, "f", Some(recorded), newer.clone()).await;
    link(&pool, agent, operator).await;
    let start = vec![("f".to_string(), None), ("f".to_string(), Some(recorded))];
    let state = |mut g: Vec<(String, Option<Uuid>)>| {
        g.sort();
        g
    };
    assert_eq!(state(groups(&pool).await), start, "PREMISE");
    let bench = Bench::new(&pool, true).await;
    let line = [(agent, "f", listed)];

    // Refused, and the other flag does not let it through.
    for flags in [&[][..], &["--allow-unreadable"][..]] {
        let m = bench.manifest();
        let r = bench.apply_plan(&line, flags, "1", "any", &m);
        r.expect(
            3,
            &["REFUSED", &recorded.to_string(), "--allow-group-mismatch"],
        );
        assert!(!Path::new(&m).exists());
    }
    assert_eq!(state(groups(&pool).await), start);
    for file in [&older, &newer] {
        assert!(!served(&pool, operator, agent, file).await, "before");
    }

    // One list cannot name two groups for the pair, whatever the flags.
    bench
        .verb(
            &[(agent, "f", listed), (agent, "f", recorded)],
            &["--allow-group-mismatch", "--allow-unreadable"],
        )
        .expect(1, &["is listed twice"]);

    // With the flag it is recorded, and the audit row and manifest say so.
    let m = bench.manifest();
    bench
        .apply(&line, &["--allow-group-mismatch"], "1", &m)
        .expect(0, &["APPLIED", "1 already set", "NOT the listed group"]);
    let mut want = vec![
        ("f".to_string(), Some(listed)),
        ("f".to_string(), Some(recorded)),
    ];
    want.sort();
    assert_eq!(state(groups(&pool).await), want);
    assert!(served(&pool, operator, agent, &older).await, "after");
    assert!(!served(&pool, operator, agent, &newer).await, "after");
    let rows = trail(&pool).await;
    assert_eq!(rows[0]["allow_group_mismatch"], true);
    assert_eq!(rows[0]["allow_unreadable"], false);
    assert_eq!(manifest_flags(&m), [json!(true), json!(false)]);
    bench.done(&pool).await;
}

/// The only write is not used up on a group that gives the snapshot no reader.
#[sqlx::test(migrations = "../../migrations")]
async fn a_line_must_give_the_snapshot_a_reader(pool: PgPool) {
    let (operator, own) = fixture::seed_human_operator(&pool, "a person").await;
    let (_, unrelated) = fixture::seed_human_operator(&pool, "someone else").await;
    let orphan = snapshot(&pool, random32(), "f-orphan", None).await;
    let agent = snapshot(&pool, random32(), "f-own", None).await;
    link(&pool, agent, operator).await;
    let bench = Bench::new(&pool, true).await;
    for (line, why) in [
        ((orphan, "f-orphan", unrelated), "has no human operator"),
        (
            (agent, "f-own", unrelated),
            "does not write the personal group",
        ),
    ] {
        for flags in [&[][..], &["--allow-group-mismatch"][..]] {
            bench
                .apply_plan(&[line], flags, "1", "any", &bench.manifest())
                .expect(3, &["REFUSED", why, "--allow-unreadable"]);
        }
    }
    assert!(groups(&pool).await.iter().all(|(_, g)| g.is_none()));

    // The operator's own personal group is a normal target.
    assert!(!served(&pool, operator, agent, &rules("f-own")).await);
    bench
        .apply(&[(agent, "f-own", own)], &[], "1", &bench.manifest())
        .expect(0, &["APPLIED", "kind=personal", "operator_will_read=yes"]);
    assert!(served(&pool, operator, agent, &rules("f-own")).await);

    // The flag lets the other through, and the audit row and manifest say so.
    let m = bench.manifest();
    bench
        .apply(
            &[(orphan, "f-orphan", unrelated)],
            &["--allow-unreadable"],
            "1",
            &m,
        )
        .expect(0, &["kind=personal", "operator=-\toperator_will_read=no"]);
    let flags: Vec<Value> = trail(&pool)
        .await
        .into_iter()
        .filter(|d| d["snapshots"][0]["agent"] == json!(orphan))
        .map(|d| json!([d["allow_group_mismatch"], d["allow_unreadable"]]))
        .collect();
    assert_eq!(flags, [json!([false, true])]);
    assert_eq!(manifest_flags(&m), [json!(false), json!(true)]);
    bench.done(&pool).await;
}

/// The same snapshot and count, another reader.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_changed_since_the_dry_run_stops_the_apply(pool: PgPool) {
    let admin = human(&pool).await;
    let team = fixture::verb_team_group(&pool, "the team", admin).await;
    let agent = snapshot(&pool, random32(), "f", None).await;
    let bench = Bench::new(&pool, true).await;
    let (line, flags) = ([(agent, "f", team)], ["--allow-unreadable"]);
    let plan = bench.plan(&line, &flags);
    link(&pool, agent, admin).await;
    bench
        .apply_plan(&line, &flags, "1", &plan, &bench.manifest())
        .expect(1, &["--confirm-plan is not the digest"]);
    assert!(groups(&pool).await.iter().all(|(_, g)| g.is_none()));
    bench
        .apply(&line, &flags, "1", &bench.manifest())
        .expect(0, &["APPLIED", "operator_will_read=yes"]);
    bench.done(&pool).await;
}

/// An agent identity changes with the model or the prompt; the folder's group
/// does not. So the other agents of a folder count, in the graph and the list.
#[sqlx::test(migrations = "../../migrations")]
async fn a_folder_has_one_group_across_agents(pool: PgPool) {
    let (operator, holder) = (human(&pool).await, human(&pool).await);
    let recorded = fixture::verb_team_group(&pool, "the recorded team", holder).await;
    let listed = fixture::verb_team_group(&pool, "the listed team", operator).await;
    let first = snapshot(&pool, random32(), "f", Some(recorded)).await;
    let second = snapshot(&pool, random32(), "f", None).await;
    let (third, fourth) = (
        snapshot(&pool, random32(), "g", None).await,
        snapshot(&pool, random32(), "g", None).await,
    );
    // Another folder's group is no evidence for this one.
    snapshot(&pool, random32(), "h", Some(recorded)).await;
    for agent in [second, third, fourth] {
        link(&pool, agent, operator).await;
    }
    fixture::verb_team_group_add(&pool, recorded, operator, "writer").await;
    let start = groups(&pool).await;
    let bench = Bench::new(&pool, true).await;
    let flag = ["--allow-group-mismatch"];
    let print = |folder: &str, group: Uuid, how: &str, agent: Uuid| {
        format!("  OTHER-GROUP\tfolder={folder:?}\t{group} {how} for agent {agent}")
    };
    let across = print("f", recorded, "recorded", first);

    // Recorded under another agent.
    let line = [(second, "f", listed)];
    let m = bench.manifest();
    bench.apply_plan(&line, &[], "1", "any", &m).expect(
        3,
        &[
            "REFUSED",
            "--allow-group-mismatch",
            "nothing was written",
            &across,
        ],
    );
    assert!(!Path::new(&m).exists());

    // Two lines of one list, neither recorded: both are refused.
    let pair = [(third, "g", recorded), (fourth, "g", listed)];
    let (one, two) = (
        print("g", listed, "listed", fourth),
        print("g", recorded, "listed", third),
    );
    bench
        .apply_plan(&pair, &[], "2", "any", &bench.manifest())
        .expect(3, &["2 line(s) refused", &one, &two]);
    assert_eq!(groups(&pool).await, start);
    assert!(!served(&pool, operator, second, &rules("f")).await);

    // CONTROL: the folder's own group needs no flag, for every agent of it.
    let r = bench.verb(
        &[
            (second, "f", recorded),
            (third, "g", listed),
            (fourth, "g", listed),
        ],
        &[],
    );
    r.expect(0, &["3 snapshot(s) to set"]);
    assert!(!r.out.contains("OTHER-GROUP"), "{}", r.out);

    // With the flag the other groups are still printed, and it applies.
    bench.verb(&pair, &flag).expect(0, &[&one, &two]);
    bench
        .apply(&line, &flag, "1", &bench.manifest())
        .expect(0, &["APPLIED", &across]);
    assert!(served(&pool, operator, second, &rules("f")).await);
    bench.done(&pool).await;
}

/// The flag accepts the other groups the dry run printed, not a later one.
#[sqlx::test(migrations = "../../migrations")]
async fn another_group_recorded_since_the_dry_run_stops_the_apply(pool: PgPool) {
    let operator = human(&pool).await;
    let listed = fixture::verb_team_group(&pool, "the listed team", operator).await;
    let other = fixture::verb_team_group(&pool, "another team", operator).await;
    let key = random32();
    let agent = snapshot(&pool, key, "f", None).await;
    link(&pool, agent, operator).await;
    let bench = Bench::new(&pool, true).await;
    let (line, flag) = ([(agent, "f", listed)], ["--allow-group-mismatch"]);
    // Under the same agent, then under another one.
    for key in [key, random32()] {
        let plan = bench.plan(&line, &flag);
        snapshot_of(&pool, key, "f", Some(other), b"later rules".to_vec()).await;
        bench
            .apply_plan(&line, &flag, "1", &plan, &bench.manifest())
            .expect(1, &["--confirm-plan is not the digest"]);
    }
    assert!(groups(&pool).await.iter().all(|(_, g)| *g != Some(listed)));
    bench
        .apply(&line, &flag, "1", &bench.manifest())
        .expect(0, &["APPLIED"]);
    bench.done(&pool).await;
}
