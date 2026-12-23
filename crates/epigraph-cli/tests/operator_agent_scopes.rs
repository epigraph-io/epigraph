//! `epigraph-operator agent-scopes list|grant|revoke|handover|seed|reverse`
//! (backlogs 4331effc and 88195c94, over migration 356's `agent_scopes`), driven through the real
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
//!   the row's end date);
//! * provisioning a newly registered identity: its personal group and the
//!   three default classes are declared by a maintenance login, exactly;
//! * `handover` moves what rides one role attachment to another agent's live
//!   attachment of the same role and nothing else, all or nothing; a
//!   registration's succession copy carries NO scope until it is run.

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

const FOLDER: &str = "ags-handover";

/// Define `role` over a new team group, attached agents only; returns the group.
async fn attached_role(pool: &PgPool, role: &'static str) -> Uuid {
    let (owner, _) = fixture::seed_human_operator(pool, &format!("ags-owner-{role}")).await;
    fixture::as_role(pool, "epigraph_maintenance", move |mut c| async move {
        let group: Uuid =
            sqlx::query_scalar("SELECT public.epigraph_create_team_group($1, $2, 'scope test')")
                .bind(format!("Synthetic Scope Team {role}"))
                .bind(owner)
                .fetch_one(&mut *c)
                .await
                .expect("create the team group");
        sqlx::query_scalar::<_, Uuid>(
            "SELECT public.epigraph_define_group_role($1, 'synthetic', $2, 'writer', \
                    'attached_agents'::text, 'scope test')",
        )
        .bind(role)
        .bind(group)
        .fetch_one(&mut *c)
        .await
        .expect("define the role");
        (c, group)
    })
    .await
}

/// Register an identity through the attestor, naming `parent`.
async fn register(pool: &PgPool, parent: Option<Uuid>) -> Uuid {
    let key = [
        Uuid::new_v4().as_bytes().to_vec(),
        Uuid::new_v4().as_bytes().to_vec(),
    ]
    .concat();
    let hash = blake3::hash(&key).to_hex().to_string();
    fixture::as_role(
        pool,
        "epigraph_identity_attestor",
        move |mut c| async move {
            let id: Uuid = sqlx::query_scalar(
                "SELECT agent_id FROM public.epigraph_register_agent_identity( \
                 $1, $2, 'test-model-scopes', $3, $4, NULL, $5)",
            )
            .bind(&key)
            .bind(parent)
            .bind(&hash)
            .bind(FOLDER)
            .bind(serde_json::json!({"in_prompt": {}}))
            .fetch_one(&mut *c)
            .await
            .expect("the attestor registers the identity");
            (c, id)
        },
    )
    .await
}

/// Attach `agent` to `role` for `from`..`to` seconds from now.
async fn attach(
    pool: &PgPool,
    role: &'static str,
    agent: Uuid,
    from: Option<f64>,
    to: Option<f64>,
) -> Uuid {
    fixture::as_role(pool, "epigraph_maintenance", move |mut c| async move {
        let id: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, \
                    now() + make_interval(secs => $3), now() + make_interval(secs => $4), \
                    'scope test')",
        )
        .bind(role)
        .bind(agent)
        .bind(from)
        .bind(to)
        .fetch_one(&mut *c)
        .await
        .expect("attach the agent");
        (c, id)
    })
    .await
}

async fn detach(pool: &PgPool, role: &'static str, agent: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", move |mut c| async move {
        sqlx::query("SELECT * FROM public.epigraph_detach_agent_from_role($1, $2, 'scope test')")
            .bind(role)
            .bind(agent)
            .execute(&mut *c)
            .await
            .expect("detach the agent");
        (c, ())
    })
    .await;
}

/// Declare one scope through the grant definer.
async fn declare(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    class: &'static str,
    window: (Option<f64>, Option<f64>),
    attachment: Option<Uuid>,
) -> Uuid {
    fixture::as_role(pool, "epigraph_maintenance", move |mut c| async move {
        let id: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'declared', \
                    now() + make_interval(secs => $4), now() + make_interval(secs => $5), $6)",
        )
        .bind(agent)
        .bind(group)
        .bind(class)
        .bind(window.0)
        .bind(window.1)
        .bind(attachment)
        .fetch_one(&mut *c)
        .await
        .expect("declare the scope");
        (c, id)
    })
    .await
}

type Held = (
    Uuid,
    String,
    Option<Uuid>,
    Option<chrono::DateTime<chrono::Utc>>,
);

/// An agent's un-revoked rows: (group, class, attachment, end).
async fn held(pool: &PgPool, agent: Uuid) -> Vec<Held> {
    sqlx::query_as(
        "SELECT group_id, action_class, role_attachment_id, valid_to FROM agent_scopes \
          WHERE agent_id = $1 AND revoked_at IS NULL ORDER BY action_class, group_id",
    )
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("agent_scopes")
}

fn run_handover(from: Uuid, to: Uuid, manifest: Option<&Path>, dsn: &str) -> Run {
    let (from, to) = (from.to_string(), to.to_string());
    let mut args = vec![
        "agent-scopes",
        "handover",
        "--from-attachment",
        &from,
        "--to-attachment",
        &to,
        "--reason",
        "role handover",
    ];
    if let Some(m) = manifest {
        args.extend(["--apply", "--manifest-out", m.to_str().expect("utf-8")]);
    }
    run_dsn(&args, dsn)
}

async fn drop_login(pool: &PgPool, role: &str) {
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(pool)
        .await
        .expect("drop role");
}

/// Provisioning on the migrated schema: registration declares nothing; the
/// maintenance login may create the personal group and declare the three
/// default classes in it, and exactly those rows exist.
#[sqlx::test(migrations = "../../migrations")]
async fn a_provisioned_identity_holds_exactly_the_scopes_declared_for_it(pool: PgPool) {
    let agent = register(&pool, None).await;
    assert_eq!(
        totals(&pool).await,
        (0, 0, 0),
        "a registration declares none"
    );
    let (role, dsn) = maintenance_login(&pool).await;

    let mut conn = <sqlx::PgConnection as sqlx::Connection>::connect(&dsn)
        .await
        .expect("connect as the maintenance login");
    let personal: Uuid = sqlx::query_scalar("SELECT public.epigraph_ensure_personal_group($1)")
        .bind(agent)
        .fetch_one(&mut conn)
        .await
        .expect("the maintenance login may create the personal group");
    sqlx::Connection::close(conn).await.expect("close");

    let (a, g) = (agent.to_string(), personal.to_string());
    let m = tmp("provision");
    let done = run_dsn(
        &[
            "agent-scopes",
            "grant",
            "--agent",
            &a,
            "--group",
            &g,
            "--class",
            "claim_write",
            "--class",
            "evidence_write",
            "--class",
            "edge_write",
            "--reason",
            "provisioned",
            "--apply",
            "--manifest-out",
            m.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(done.code, 0, "{}", done.show());
    assert_eq!(
        live_scopes(&pool, &[agent]).await,
        BTreeMap::from([(
            (agent, personal),
            set(&["claim_write", "evidence_write", "edge_write"])
        )])
    );
    assert_eq!(totals(&pool).await, (3, 3, 0));
    let _ = std::fs::remove_file(&m);
    drop_login(&pool, &role).await;
}

/// What a handover moves, what it leaves, and its reverse.
#[sqlx::test(migrations = "../../migrations")]
async fn a_handover_moves_exactly_the_scopes_riding_the_old_attachment(pool: PgPool) {
    let team = attached_role(&pool, "role:ags-one").await;
    let other_team = attached_role(&pool, "role:ags-two").await;
    let (old, new) = (register(&pool, None).await, register(&pool, None).await);
    let old_att = attach(&pool, "role:ags-one", old, None, None).await;
    let old_other = attach(&pool, "role:ags-two", old, None, None).await;
    let new_att = attach(&pool, "role:ags-one", new, None, Some(86_400.0)).await;

    declare(&pool, old, team, "claim_write", (None, None), Some(old_att)).await;
    declare(
        &pool,
        old,
        team,
        "edge_write",
        (Some(3_600.0), Some(7_200.0)),
        Some(old_att),
    )
    .await;
    declare(
        &pool,
        old,
        team,
        "evidence_write",
        (None, None),
        Some(old_att),
    )
    .await;
    declare(
        &pool,
        old,
        team,
        "label_write",
        (None, Some(0.5)),
        Some(old_att),
    )
    .await;
    // Not the role's: declared off it, and on another role's attachment.
    declare(&pool, old, other_team, "label_write", (None, None), None).await;
    declare(
        &pool,
        old,
        other_team,
        "claim_write",
        (None, None),
        Some(old_other),
    )
    .await;
    // Held by the new identity on the new attachment already.
    declare(
        &pool,
        new,
        team,
        "evidence_write",
        (None, None),
        Some(new_att),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    assert_eq!(totals(&pool).await, (7, 7, 0));
    let old_before = held(&pool, old).await;
    let edge_end = old_before
        .iter()
        .find(|r| r.1 == "edge_write")
        .expect("the edge row")
        .3;
    let (role, dsn) = maintenance_login(&pool).await;

    let dry = run_handover(old_att, new_att, None, &dsn);
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert_eq!(totals(&pool).await, (7, 7, 0), "a dry run writes nothing");
    assert_eq!(held(&pool, old).await, old_before);

    let m1 = tmp("handover");
    let done = run_handover(old_att, new_att, Some(&m1), &dsn);
    assert_eq!(done.code, 0, "{}", done.show());
    for (state, n) in [
        ("MOVED\t", 2),
        ("PRESENT\t", 1),
        ("ENDED\t", 1),
        ("NOTICE\t", 1),
    ] {
        assert_eq!(
            done.stdout.lines().filter(|l| l.starts_with(state)).count(),
            n,
            "{state}{}",
            done.show()
        );
    }
    let kept_old = vec![
        (other_team, "claim_write".to_string(), Some(old_other), None),
        (other_team, "label_write".to_string(), None, None),
    ];
    assert_eq!(held(&pool, old).await, kept_old);
    assert_eq!(
        held(&pool, new).await,
        vec![
            (team, "claim_write".to_string(), Some(new_att), None),
            (team, "edge_write".to_string(), Some(new_att), edge_end),
            (team, "evidence_write".to_string(), Some(new_att), None),
        ],
        "the same keys and window ends, on the new attachment, and no other"
    );
    let still_closed: bool = sqlx::query_scalar(
        "SELECT valid_from > now() + interval '50 minutes' FROM agent_scopes \
          WHERE agent_id = $1 AND action_class = 'edge_write'",
    )
    .bind(new)
    .fetch_one(&pool)
    .await
    .expect("the moved edge scope");
    assert!(still_closed, "a scope not yet open does not open early");
    assert_eq!(totals(&pool).await, (9, 9, 4), "one audit row per act");
    assert_eq!(
        manifest_ops(&m1),
        ["revoked", "granted", "revoked", "granted", "revoked", "revoked"]
    );

    // Reversible while the old attachment stands. The ended row cannot come
    // back, so the run reports it HELD (exit 3).
    let m1s = m1.to_str().expect("utf-8").to_string();
    let m2 = tmp("handover-undo");
    let undo_args = |m: &Path| {
        [
            "agent-scopes",
            "reverse",
            "--manifest",
            &m1s,
            "--reason",
            "undo",
            "--apply",
            "--manifest-out",
            m.to_str().expect("utf-8"),
        ]
        .map(str::to_string)
    };
    let undo = run_dsn(&undo_args(&m2), &dsn);
    assert_eq!(undo.code, 3, "{}", undo.show());
    assert_eq!(
        undo.stdout.matches("REGRANTED\t").count(),
        3,
        "{}",
        undo.show()
    );
    assert_eq!(undo.stdout.matches("HELD\t").count(), 1, "{}", undo.show());
    let mut want: Vec<Held> = old_before
        .into_iter()
        .filter(|r| !(r.0 == team && r.1 == "label_write"))
        .collect();
    want.sort_by(|a, b| (&a.1, a.0).cmp(&(&b.1, b.0)));
    let mut got = held(&pool, old).await;
    got.sort_by(|a, b| (&a.1, a.0).cmp(&(&b.1, b.0)));
    assert_eq!(got, want);
    assert_eq!(
        held(&pool, new).await,
        vec![(team, "evidence_write".to_string(), Some(new_att), None)]
    );

    // Move again, then detach the old identity: the reverse can only take the
    // new identity's rows back, not return the old one's.
    let m3 = tmp("handover-again");
    let again = run_handover(old_att, new_att, Some(&m3), &dsn);
    assert_eq!(again.code, 0, "{}", again.show());
    detach(&pool, "role:ags-one", old).await;
    let m4 = tmp("handover-late-undo");
    let late = run_dsn(
        &[
            "agent-scopes",
            "reverse",
            "--manifest",
            m3.to_str().expect("utf-8"),
            "--reason",
            "undo",
            "--apply",
            "--manifest-out",
            m4.to_str().expect("utf-8"),
        ],
        &dsn,
    );
    assert_eq!(late.code, 3, "{}", late.show());
    assert_eq!(held(&pool, old).await, kept_old, "{}", late.show());

    for m in [&m1, &m2, &m3, &m4] {
        let _ = std::fs::remove_file(m);
    }
    drop_login(&pool, &role).await;
}

/// Every refusal writes nothing: no row, no audit row, no manifest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_handover_writes_nothing(pool: PgPool) {
    let team = attached_role(&pool, "role:ags-one").await;
    attached_role(&pool, "role:ags-two").await;
    let old = register(&pool, None).await;
    let old_att = attach(&pool, "role:ags-one", old, None, None).await;
    let old_other = attach(&pool, "role:ags-two", old, None, None).await;
    declare(&pool, old, team, "claim_write", (None, None), Some(old_att)).await;
    declare(&pool, old, team, "edge_write", (None, None), Some(old_att)).await;

    // Holds one of the two keys, but off the role.
    let off_role = register(&pool, None).await;
    let off_role_att = attach(&pool, "role:ags-one", off_role, None, None).await;
    declare(&pool, off_role, team, "edge_write", (None, None), None).await;
    // Holds it on the new attachment, but in a window that is not open yet.
    let unopened = register(&pool, None).await;
    let unopened_att = attach(&pool, "role:ags-one", unopened, None, None).await;
    declare(
        &pool,
        unopened,
        team,
        "edge_write",
        (Some(3_600.0), None),
        Some(unopened_att),
    )
    .await;
    let elsewhere = register(&pool, None).await;
    let elsewhere_att = attach(&pool, "role:ags-two", elsewhere, None, None).await;
    let future = register(&pool, None).await;
    let future_att = attach(&pool, "role:ags-one", future, Some(3_600.0), None).await;
    let ended = register(&pool, None).await;
    let ended_att = attach(&pool, "role:ags-one", ended, None, Some(0.5)).await;
    let gone = register(&pool, None).await;
    let gone_att = attach(&pool, "role:ags-one", gone, None, None).await;
    detach(&pool, "role:ags-one", gone).await;
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;

    let before = totals(&pool).await;
    assert_eq!(before, (4, 4, 0));
    let (role, dsn) = maintenance_login(&pool).await;
    for (to, why) in [
        (off_role_att, "is not on the new attachment"),
        (unopened_att, "is not live"),
        (elsewhere_att, "only within one role"),
        (old_other, "only within one role"),
        (future_att, "has not opened yet"),
        (ended_att, "has ended"),
        (gone_att, "is detached"),
        (old_att, "are the same attachment"),
        (Uuid::new_v4(), "no role attachment"),
    ] {
        let m = tmp("refused");
        let r = run_handover(old_att, to, Some(&m), &dsn);
        assert_eq!(r.code, 1, "{why}: {}", r.show());
        assert!(r.stderr.contains(why), "{why}: {}", r.show());
        assert!(!m.exists(), "{why}: a refused run writes no manifest");
        assert_eq!(totals(&pool).await, before, "{why}: nothing is written");
    }
    // The same agent, attached to the role again after a detach.
    detach(&pool, "role:ags-one", old).await;
    let old_again = attach(&pool, "role:ags-one", old, None, None).await;
    let m = tmp("same-agent");
    let same = run_handover(old_att, old_again, Some(&m), &dsn);
    assert_eq!(same.code, 1, "{}", same.show());
    assert!(
        same.stderr.contains("to another identity"),
        "{}",
        same.show()
    );
    assert_eq!(totals(&pool).await, before);
    drop_login(&pool, &role).await;
}

/// A re-registered identity receives its parent's role attachment as a
/// succession copy, and NO scope: only the explicit handover moves them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_registered_successor_gets_no_scope_until_the_handover(pool: PgPool) {
    let team = attached_role(&pool, "role:ags-one").await;
    let parent = register(&pool, None).await;
    let parent_att = attach(&pool, "role:ags-one", parent, None, None).await;
    declare(
        &pool,
        parent,
        team,
        "claim_write",
        (None, None),
        Some(parent_att),
    )
    .await;

    let child = register(&pool, Some(parent)).await;
    let copy: Uuid = sqlx::query_scalar(
        "SELECT id FROM role_agents WHERE agent_id = $1 AND inherited_from = $2",
    )
    .bind(child)
    .bind(parent_att)
    .fetch_one(&pool)
    .await
    .expect("the registration copies the attachment");
    assert!(held(&pool, child).await.is_empty(), "no scope is implied");
    assert_eq!(totals(&pool).await, (1, 1, 0));

    let (role, dsn) = maintenance_login(&pool).await;
    let m = tmp("successor");
    let done = run_handover(parent_att, copy, Some(&m), &dsn);
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(held(&pool, parent).await.is_empty());
    assert_eq!(
        held(&pool, child).await,
        vec![(team, "claim_write".to_string(), Some(copy), None)]
    );
    let _ = std::fs::remove_file(&m);
    drop_login(&pool, &role).await;
}
