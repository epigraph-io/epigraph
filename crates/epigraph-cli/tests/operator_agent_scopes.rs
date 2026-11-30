//! `epigraph-operator agent-scopes list|grant|revoke|seed|reverse` (backlog
//! 4331effc, over migration 356's `agent_scopes`), driven through the real
//! binary against a `#[sqlx::test]` database migrated 001 -> head, as a real
//! NOSUPERUSER maintenance login.
//!
//! What is pinned:
//! * a dry run of every writing verb writes no row, no audit row and no
//!   manifest; `--apply` needs `--manifest-out`;
//! * `grant --apply` writes one live row and one `platform.agent_scope_granted`
//!   row per class, and a manifest; a second grant of a declared key is
//!   refused with nothing written; a human is refused (356's AGS02);
//! * `list` prints the declared rows beside the effective role's classes;
//! * `reverse --manifest` revokes what a run granted (one
//!   `platform.agent_scope_revoked` row each), a repeat is ALREADY, and the
//!   reverse's own manifest grants the keys again;
//! * `seed --from-memberships` declares exactly writer -> {claim_write,
//!   evidence_write, edge_write, label_write} and admin -> those plus
//!   {share_publicize, group_admin} per live membership (reader: nothing) of
//!   every agent with an active OAuth client or a live operator link; it
//!   skips an agent whose only client is revoked, an agent whose only link
//!   is retired, an agent with neither, and a registered human operator; it
//!   prints per-role and per-group-kind counts; a wrong `--confirm-count`
//!   writes nothing; a re-run plans nothing; its manifest reverses it;
//! * whether any other agent is "a human or a role node" is the LIVE guard's
//!   call: an agent left at 001's default `agent_type` 'human' with an active
//!   client is skipped (SKIPPED-GUARD, the run goes on, every count leaves it
//!   out) under 356's guard, and granted its rows under a guard that, like
//!   370's, reads only registered operators and catalogued role nodes;
//! * `reverse` re-grants a revoked row from the RECORD's window, not the
//!   manifest line's (a manifest with its `valid_to` dropped still re-grants
//!   the row's end date).

mod viewer_fixture;

use epigraph_db::AgentRepository;
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const WRITER: [&str; 4] = ["claim_write", "evidence_write", "edge_write", "label_write"];
const ADMIN: [&str; 6] = [
    "claim_write",
    "evidence_write",
    "edge_write",
    "label_write",
    "share_publicize",
    "group_admin",
];

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

fn run_dsn<S: AsRef<std::ffi::OsStr>>(args: &[S], dsn: &str) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// A fresh NOSUPERUSER login in `epigraph_maintenance`: `(role, dsn)`.
async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("ags_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    (role.clone(), format!("{scheme}://{role}:probe-only@{host}"))
}

/// A service OAuth client of `agent` with `status`.
async fn client_of(pool: &PgPool, agent: Uuid, status: &str) {
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, client_type, \
                                    allowed_scopes, granted_scopes, status, agent_id, \
                                    legal_entity_name, legal_contact_email) \
         VALUES ($1, $2, 'ags test service', 'service', ARRAY['claims:write'], \
                 ARRAY['claims:write'], $3, $4, 'Fixture Org', 'fixture@example.invalid')",
    )
    .bind(format!("ags_{}", Uuid::new_v4().simple()))
    .bind(
        blake3::hash(Uuid::new_v4().as_bytes())
            .as_bytes()
            .as_slice(),
    )
    .bind(status)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the service client");
}

/// `(agent, group) -> live classes`, for `agents`.
async fn live_scopes(pool: &PgPool, agents: &[Uuid]) -> BTreeMap<(Uuid, Uuid), BTreeSet<String>> {
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT agent_id, group_id, action_class FROM agent_scopes \
          WHERE revoked_at IS NULL AND agent_id = ANY($1)",
    )
    .bind(agents)
    .fetch_all(pool)
    .await
    .expect("agent_scopes");
    let mut out: BTreeMap<(Uuid, Uuid), BTreeSet<String>> = BTreeMap::new();
    for (a, g, c) in rows {
        out.entry((a, g)).or_default().insert(c);
    }
    out
}

/// `(rows of any state, granted events, revoked events)` over every agent.
async fn totals(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM agent_scopes), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type = 'platform.agent_scope_granted'), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type = 'platform.agent_scope_revoked')",
    )
    .fetch_one(pool)
    .await
    .expect("totals")
}

/// Granted / revoked events per agent.
async fn events_by_agent(pool: &PgPool, event: &str) -> BTreeMap<Uuid, i64> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT agent_id, count(*) FROM security_events WHERE event_type = $1 GROUP BY agent_id",
    )
    .bind(event)
    .fetch_all(pool)
    .await
    .expect("events");
    rows.into_iter().collect()
}

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| (*s).to_string()).collect()
}

fn tmp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ags-{name}-{}.jsonl", Uuid::new_v4()))
}

fn manifest_ops(p: &Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .expect("manifest")
        .lines()
        .skip(1)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).expect("line");
            v["op"].as_str().expect("op").to_string()
        })
        .collect()
}

/// An agent left at 001's default `agent_type` ('human'), not a registered
/// human operator, with an active service client and its personal group.
async fn default_typed_agent(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
    let (agent, personal) = fixture::seed_agent_with_group(pool, label).await;
    sqlx::query("UPDATE agents SET agent_type = DEFAULT WHERE id = $1")
        .bind(agent)
        .execute(pool)
        .await
        .expect("default agent_type");
    let t: Option<String> = sqlx::query_scalar("SELECT agent_type::text FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("agent_type");
    assert_eq!(t.as_deref(), Some("human"), "001's default");
    let operator: bool = sqlx::query_scalar("SELECT public.epigraph_is_human_operator($1)")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("is_human_operator");
    assert!(!operator, "not a registered operator");
    client_of(pool, agent, "active").await;
    (agent, personal)
}

/// grant, list, revoke and reverse on one agent, end to end.
///
/// Verified to fail: the grant's dry run committing -> the "dry run writes
/// nothing" assertion fails; reverse not revoking a granted line -> the
/// "reverse leaves no live row" assertion fails.
#[sqlx::test(migrations = "../../migrations")]
async fn grant_list_revoke_and_reverse_write_audited_rows_only_under_apply(pool: PgPool) {
    let (agent, personal) = fixture::seed_agent_with_group(&pool, "ags-grant").await;
    client_of(&pool, agent, "active").await;
    let (human, human_group) = fixture::seed_human_operator(&pool, "ags-grant-human").await;
    let (role, dsn) = maintenance_login(&pool).await;
    let (a, g) = (agent.to_string(), personal.to_string());
    let grant = |extra: &[&str]| {
        let mut v = vec![
            "agent-scopes",
            "grant",
            "--agent",
            a.as_str(),
            "--group",
            g.as_str(),
            "--class",
            "edge_write",
            "--class",
            "label_write",
            "--reason",
            "fixture grant",
        ];
        v.extend_from_slice(extra);
        v.into_iter().map(str::to_string).collect::<Vec<String>>()
    };

    // Dry run: nothing, not even the manifest it was given.
    let m_dry = tmp("grant-dry");
    let dry = run_dsn(
        &grant(&["--manifest-out", m_dry.to_str().expect("utf-8")]),
        &dsn,
    );
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert_eq!(totals(&pool).await, (0, 0, 0), "a dry run writes nothing");
    assert!(!m_dry.exists(), "a dry run writes no manifest");

    // --apply without a manifest: refused before connecting.
    let bare = run_dsn(&grant(&["--apply"]), &dsn);
    assert_eq!(bare.code, 1, "{}", bare.show());
    assert!(bare.stderr.contains("--manifest-out"), "{}", bare.show());
    assert_eq!(totals(&pool).await, (0, 0, 0));

    // Apply.
    let m1 = tmp("grant");
    let m1s = m1.to_str().expect("utf-8").to_string();
    let applied = run_dsn(&grant(&["--apply", "--manifest-out", &m1s]), &dsn);
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert_eq!(
        live_scopes(&pool, &[agent]).await,
        BTreeMap::from([((agent, personal), set(&["edge_write", "label_write"]))])
    );
    assert_eq!(totals(&pool).await, (2, 2, 0), "one audit row per grant");
    assert_eq!(
        events_by_agent(&pool, "platform.agent_scope_granted").await,
        BTreeMap::from([(agent, 2)])
    );
    assert_eq!(manifest_ops(&m1), vec!["granted", "granted"]);

    // A declared key again: refused, nothing written.
    let m_dup = tmp("dup");
    let dup = run_dsn(
        &grant(&["--apply", "--manifest-out", m_dup.to_str().expect("utf-8")]),
        &dsn,
    );
    assert_eq!(dup.code, 1, "{}", dup.show());
    assert!(
        dup.stderr.contains("already has an un-revoked"),
        "{}",
        dup.show()
    );
    assert!(!m_dup.exists(), "a refused run writes no manifest");
    assert_eq!(totals(&pool).await, (2, 2, 0));

    // A human: 356's guard refuses it.
    let (h, hg) = (human.to_string(), human_group.to_string());
    let m_h = tmp("human");
    let refused = run_dsn(
        &[
            "agent-scopes",
            "grant",
            "--agent",
            &h,
            "--group",
            &hg,
            "--class",
            "claim_write",
            "--reason",
            "no",
            "--apply",
            "--manifest-out",
            m_h.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(refused.code, 1, "{}", refused.show());
    assert!(refused.stderr.contains("AGS02"), "{}", refused.show());
    assert!(!m_h.exists());
    assert_eq!(totals(&pool).await, (2, 2, 0));

    // list: declared beside effective.
    let list = run_dsn(&["agent-scopes", "list", "--agent", &a], &dsn);
    assert_eq!(list.code, 0, "{}", list.show());
    let group_line = list
        .stdout
        .lines()
        .find(|l| l.starts_with(&format!("GROUP\t{personal}")))
        .unwrap_or_else(|| panic!("a GROUP line for the personal group:\n{}", list.show()));
    assert!(
        group_line.contains("role=admin")
            && group_line.contains(
                "effective=claim_write,edge_write,evidence_write,group_admin,label_write,\
                 share_publicize"
            )
            && group_line.contains("declared=edge_write,label_write")
            && group_line
                .contains("undeclared=claim_write,evidence_write,group_admin,share_publicize"),
        "{group_line}"
    );
    assert_eq!(
        list.stdout.matches("SCOPE\tLIVE").count(),
        2,
        "{}",
        list.show()
    );

    // Reverse: dry run, then apply.
    let rdry = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            &m1s,
            "--reason",
            "undo",
        ],
        &dsn,
    );
    assert_eq!(rdry.code, 0, "{}", rdry.show());
    assert_eq!(
        totals(&pool).await,
        (2, 2, 0),
        "a reverse dry run writes nothing"
    );
    let m2 = tmp("undo");
    let m2s = m2.to_str().expect("utf-8").to_string();
    let undo = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            &m1s,
            "--reason",
            "undo",
            "--apply",
            "--manifest-out",
            &m2s,
        ],
        &dsn,
    );
    assert_eq!(undo.code, 0, "{}", undo.show());
    assert!(
        live_scopes(&pool, &[agent]).await.is_empty(),
        "{}",
        undo.show()
    );
    assert_eq!(totals(&pool).await, (2, 2, 2), "one audit row per revoke");
    assert_eq!(manifest_ops(&m2), vec!["revoked", "revoked"]);

    // A repeat: ALREADY, nothing written.
    let m3 = tmp("again");
    let again = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            &m1s,
            "--reason",
            "undo",
            "--apply",
            "--manifest-out",
            m3.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(again.code, 0, "{}", again.show());
    assert_eq!(
        again.stdout.matches("ALREADY").count(),
        2,
        "{}",
        again.show()
    );
    assert_eq!(totals(&pool).await, (2, 2, 2));

    // The reverse's own manifest grants the keys again (new rows, from now).
    let m4 = tmp("redo");
    let redo = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            &m2s,
            "--reason",
            "redo",
            "--apply",
            "--manifest-out",
            m4.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(redo.code, 0, "{}", redo.show());
    assert_eq!(
        redo.stdout.matches("REGRANTED").count(),
        2,
        "{}",
        redo.show()
    );
    let live = live_scopes(&pool, &[agent]).await;
    assert_eq!(
        live,
        BTreeMap::from([((agent, personal), set(&["edge_write", "label_write"]))])
    );
    assert_eq!(totals(&pool).await, (4, 4, 2));

    // revoke by id.
    let id: Uuid = sqlx::query_scalar(
        "SELECT id FROM agent_scopes WHERE agent_id = $1 AND action_class = 'edge_write' \
            AND revoked_at IS NULL",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the live edge_write scope");
    let ids = id.to_string();
    let rv_dry = run_dsn(
        &[
            "agent-scopes",
            "revoke",
            "--scope",
            &ids,
            "--reason",
            "narrow",
        ],
        &dsn,
    );
    assert_eq!(rv_dry.code, 0, "{}", rv_dry.show());
    assert_eq!(
        totals(&pool).await,
        (4, 4, 2),
        "a revoke dry run writes nothing"
    );
    let m5 = tmp("revoke");
    let rv = run_dsn(
        &[
            "agent-scopes",
            "revoke",
            "--scope",
            &ids,
            "--reason",
            "narrow",
            "--apply",
            "--manifest-out",
            m5.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(rv.code, 0, "{}", rv.show());
    assert_eq!(
        live_scopes(&pool, &[agent]).await,
        BTreeMap::from([((agent, personal), set(&["label_write"]))])
    );
    assert_eq!(totals(&pool).await, (4, 4, 3));
    assert_eq!(manifest_ops(&m5), vec!["revoked"]);

    // A windowed scope, revoked, then reversed from a manifest whose line
    // lost its `valid_to`: the re-grant takes the RECORD's window end.
    let until = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let m6 = tmp("windowed");
    let windowed = run_dsn(
        &[
            "agent-scopes",
            "grant",
            "--agent",
            &a,
            "--group",
            &g,
            "--class",
            "claim_write",
            "--valid-to",
            &until,
            "--reason",
            "windowed",
            "--apply",
            "--manifest-out",
            m6.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(windowed.code, 0, "{}", windowed.show());
    let (wid, wto): (Uuid, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT id, valid_to FROM agent_scopes WHERE agent_id = $1 \
            AND action_class = 'claim_write' AND revoked_at IS NULL",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the windowed scope");
    assert!(wto.is_some());
    let m7 = tmp("windowed-revoke");
    let wrv = run_dsn(
        &[
            "agent-scopes",
            "revoke",
            "--scope",
            &wid.to_string(),
            "--reason",
            "pause",
            "--apply",
            "--manifest-out",
            m7.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(wrv.code, 0, "{}", wrv.show());
    let text = std::fs::read_to_string(&m7).expect("manifest");
    let mut out_lines: Vec<String> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        if i == 0 {
            out_lines.push(l.to_string());
            continue;
        }
        let mut v: serde_json::Value = serde_json::from_str(l).expect("line");
        assert!(v["valid_to"].is_string(), "{l}");
        v["valid_to"] = serde_json::Value::Null;
        out_lines.push(v.to_string());
    }
    let m7_edited = tmp("windowed-revoke-edited");
    std::fs::write(&m7_edited, out_lines.join("\n") + "\n").expect("write edited manifest");
    let m8 = tmp("windowed-regrant");
    let wre = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            m7_edited.to_str().expect("utf-8"),
            "--reason",
            "resume",
            "--apply",
            "--manifest-out",
            m8.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(wre.code, 0, "{}", wre.show());
    assert_eq!(wre.stdout.matches("REGRANTED").count(), 1, "{}", wre.show());
    let regranted: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT valid_to FROM agent_scopes WHERE agent_id = $1 \
            AND action_class = 'claim_write' AND revoked_at IS NULL",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the re-granted scope");
    assert_eq!(
        regranted, wto,
        "the re-grant keeps the record's window end, not the manifest's"
    );
    assert_eq!(totals(&pool).await, (6, 6, 4));

    for m in [&m1, &m2, &m3, &m4, &m5, &m6, &m7, &m7_edited, &m8] {
        let _ = std::fs::remove_file(m);
    }
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(&pool)
        .await
        .expect("drop role");
}

/// `seed --from-memberships` declares today's effective grants of exactly
/// the eligible agents, and its manifest reverses it.
///
/// Verified to fail (mutation probes recorded in the commit): the seed
/// counting a non-active client as eligible -> `revoked_only` is seeded; admin
/// mapped like writer -> the admin groups' class sets differ; the dry run
/// committed -> the "dry run writes nothing" assertion fails.
#[sqlx::test(migrations = "../../migrations")]
async fn seed_declares_todays_effective_grants_of_eligible_agents_only(pool: PgPool) {
    // The human operator: active human client -> eligible by client, but
    // skipped (356 refuses a human).
    let (human, human_group) = fixture::seed_human_operator(&pool, "ags-seed-human").await;
    // linked: a live operator link (writer in the human's personal group),
    // admin of its own personal group, writer of one team, reader of another.
    let (linked, linked_personal) = fixture::seed_agent_with_group(&pool, "ags-seed-linked").await;
    let mut conn = pool.acquire().await.expect("acquire");
    let link = AgentRepository::link_operator(&mut conn, linked, human)
        .await
        .expect("live link");
    drop(conn);
    assert_eq!(link.operator_group_id, human_group);
    let team = fixture::verb_team_group(&pool, "ags seed team", human).await;
    fixture::verb_team_group_add(&pool, team, linked, "writer").await;
    let reading = fixture::verb_team_group(&pool, "ags seed reading team", human).await;
    fixture::verb_team_group_add(&pool, reading, linked, "reader").await;
    // client: an active client, admin of its own personal group.
    let (client, client_personal) = fixture::seed_agent_with_group(&pool, "ags-seed-client").await;
    client_of(&pool, client, "active").await;
    // revoked_only: its only client is revoked.
    let (revoked_only, _) = fixture::seed_agent_with_group(&pool, "ags-seed-revoked").await;
    client_of(&pool, revoked_only, "revoked").await;
    // mixed: a revoked client and an active one.
    let (mixed, mixed_personal) = fixture::seed_agent_with_group(&pool, "ags-seed-mixed").await;
    client_of(&pool, mixed, "revoked").await;
    client_of(&pool, mixed, "active").await;
    // bare: no client, no link.
    let (bare, _) = fixture::seed_agent_with_group(&pool, "ags-seed-bare").await;
    // retired: only a RETIRED operator link (no client), admin of its own
    // personal group.
    let (retired, _) = fixture::seed_agent_with_group(&pool, "ags-seed-retired").await;
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_retired_agent(&mut conn, retired, human)
        .await
        .expect("retired link");
    drop(conn);
    // defaulted: 001's default `agent_type` 'human', NOT a registered
    // operator, an active client, admin of its own personal group. 356's
    // guard refused it; migration 370's guard (live on this tree) reads only
    // registered operators and role nodes, never `agent_type`, so the seed
    // probes it, the guard admits it, and it is granted like any eligible
    // agent (`seed_follows_the_live_guard_for_a_default_typed_agent`).
    let (defaulted, defaulted_personal) = default_typed_agent(&pool, "ags-seed-defaulted").await;

    let everyone = [
        human,
        linked,
        client,
        revoked_only,
        mixed,
        bare,
        retired,
        defaulted,
    ];
    let expected: BTreeMap<(Uuid, Uuid), BTreeSet<String>> = BTreeMap::from([
        ((linked, linked_personal), set(&ADMIN)),
        ((linked, human_group), set(&WRITER)),
        ((linked, team), set(&WRITER)),
        ((client, client_personal), set(&ADMIN)),
        ((mixed, mixed_personal), set(&ADMIN)),
        ((defaulted, defaulted_personal), set(&ADMIN)),
    ]);
    let rows: usize = expected.values().map(BTreeSet::len).sum();
    assert_eq!(rows, 32);

    let (role, dsn) = maintenance_login(&pool).await;
    let base = [
        "agent-scopes",
        "seed",
        "--from-memberships",
        "--reason",
        "declare today's grants",
    ];
    let with = |extra: &[&str]| {
        let mut v: Vec<&str> = base.to_vec();
        v.extend_from_slice(extra);
        v.into_iter().map(str::to_string).collect::<Vec<String>>()
    };

    // Dry run: the plan and its counts, nothing written (not even the
    // manifest it was given).
    let m_dry = tmp("seed-dry");
    let dry = run_dsn(
        &with(&["--manifest-out", m_dry.to_str().expect("utf-8")]),
        &dsn,
    );
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(
        totals(&pool).await,
        (0, 0, 0),
        "a dry run writes nothing\n{}",
        dry.show()
    );
    assert!(!m_dry.exists(), "a dry run writes no manifest");
    assert!(
        dry.stdout
            .contains(&format!("{rows} scope row(s) to grant")),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout
            .contains("1 skipped as a registered human operator, 0 skipped by the scope guard"),
        "{}",
        dry.show()
    );
    assert!(dry.stdout.contains("(1 probed"), "{}", dry.show());
    assert!(
        dry.stdout.contains(&format!("SKIPPED-HUMAN\t{human}")),
        "{}",
        dry.show()
    );
    assert!(
        !dry.stdout.contains(&format!("SKIPPED-GUARD\t{defaulted}")),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout
            .contains(&format!("MEMBERSHIP\tagent {defaulted}")),
        "an agent the live guard admits is in the plan\n{}",
        dry.show()
    );
    for line in [
        "ROLE\tadmin\tmemberships=4\trows=24\talready=0",
        "ROLE\treader\tmemberships=1\trows=0\talready=0",
        "ROLE\twriter\tmemberships=2\trows=8\talready=0",
        "KIND\tpersonal\tmemberships=5\trows=28\talready=0",
        "KIND\tteam\tmemberships=2\trows=4\talready=0",
    ] {
        assert!(
            dry.stdout.contains(line),
            "missing {line:?}\n{}",
            dry.show()
        );
    }
    for skipped in [revoked_only, bare, retired] {
        assert!(
            !dry.stdout.contains(&skipped.to_string()),
            "{skipped} is not eligible\n{}",
            dry.show()
        );
    }

    // A wrong count: nothing written.
    let m_wrong = tmp("seed-wrong");
    let wrong = run_dsn(
        &with(&[
            "--apply",
            "--confirm-count",
            "25",
            "--manifest-out",
            m_wrong.to_str().expect("utf-8"),
        ]),
        &dsn,
    );
    assert_eq!(wrong.code, 1, "{}", wrong.show());
    assert!(!m_wrong.exists());
    assert_eq!(totals(&pool).await, (0, 0, 0));

    // Apply.
    let m = tmp("seed");
    let ms = m.to_str().expect("utf-8").to_string();
    let count = rows.to_string();
    let applied = run_dsn(
        &with(&["--apply", "--confirm-count", &count, "--manifest-out", &ms]),
        &dsn,
    );
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert_eq!(
        live_scopes(&pool, &everyone).await,
        expected,
        "{}",
        applied.show()
    );
    let n = i64::try_from(rows).expect("small");
    assert_eq!(
        totals(&pool).await,
        (n, n, 0),
        "one audit row per seeded row"
    );
    assert_eq!(
        events_by_agent(&pool, "platform.agent_scope_granted").await,
        BTreeMap::from([(linked, 14), (client, 6), (mixed, 6), (defaulted, 6)])
    );
    assert_eq!(manifest_ops(&m).len(), rows);

    // A re-run plans nothing.
    let rerun = run_dsn(&with(&[]), &dsn);
    assert_eq!(rerun.code, 0, "{}", rerun.show());
    assert!(
        rerun
            .stdout
            .contains(&format!("0 scope row(s) to grant, {rows} already declared")),
        "{}",
        rerun.show()
    );

    // Reverse.
    let m_undo = tmp("seed-undo");
    let undo = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            &ms,
            "--reason",
            "undo the seed",
            "--apply",
            "--manifest-out",
            m_undo.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(undo.code, 0, "{}", undo.show());
    assert!(
        live_scopes(&pool, &everyone).await.is_empty(),
        "{}",
        undo.show()
    );
    assert_eq!(totals(&pool).await, (n, n, n), "one audit row per revoke");

    for p in [&m, &m_undo, &m_dry] {
        let _ = std::fs::remove_file(p);
    }
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(&pool)
        .await
        .expect("drop role");
}

/// Under a guard that, like 370's, reads only registered operators and
/// catalogued role nodes (never `agent_type`), the seed grants a
/// default-typed agent its rows: the seed defers to the live guard and holds
/// no `agent_type` rule of its own.
///
/// Migration 370 installs that guard, so on a database migrated to the head
/// the test checks that the live guard is 370's (the `platform_roles` test,
/// no `agent_type` clause) instead of rewriting 356's body.
#[sqlx::test(migrations = "../../migrations")]
async fn seed_follows_the_live_guard_for_a_default_typed_agent(pool: PgPool) {
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_agent_scopes_guard()'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("the guard's definition");
    assert!(
        !def.contains("a.agent_type IN ('human', 'role')") && def.contains("platform_roles"),
        "the live guard is not 370's (platform_roles, never agent_type):\n{def}"
    );

    let (human, _) = fixture::seed_human_operator(&pool, "ags-swap-human").await;
    let (defaulted, personal) = default_typed_agent(&pool, "ags-swap-defaulted").await;
    let (role, dsn) = maintenance_login(&pool).await;
    let base = [
        "agent-scopes",
        "seed",
        "--from-memberships",
        "--reason",
        "declare today's grants",
    ];
    let dry = run_dsn(&base, &dsn);
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains(
            "1 skipped as a registered human operator, 0 skipped by the scope guard as a \
             human or role node (1 probed"
        ),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("6 scope row(s) to grant"),
        "{}",
        dry.show()
    );
    assert_eq!(totals(&pool).await, (0, 0, 0));

    let m = tmp("swap-seed");
    let mut args: Vec<&str> = base.to_vec();
    args.extend_from_slice(&[
        "--apply",
        "--confirm-count",
        "6",
        "--manifest-out",
        m.to_str().expect("utf-8"),
    ]);
    let applied = run_dsn(&args, &dsn);
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert_eq!(
        live_scopes(&pool, &[human, defaulted]).await,
        BTreeMap::from([((defaulted, personal), set(&ADMIN))]),
        "{}",
        applied.show()
    );
    assert_eq!(totals(&pool).await, (6, 6, 0));

    let _ = std::fs::remove_file(&m);
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(&pool)
        .await
        .expect("drop role");
}
