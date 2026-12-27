//! Migration 388: a prompt snapshot records its tenancy group, and a non-admin
//! operator reads only the snapshots of groups it writes (backlog 699e4d60).
//!
//! * the three request-path readers (161's history, 268's listing, 276's file
//!   read), on an `epigraph_app` session stamped with the caller: one shared
//!   identity has a snapshot in group A (its operator writes A), one in group
//!   B (the operator is only a READER member of B) and one with no group. The
//!   operator gets A's snapshot only, no row names B's or the group-less
//!   folder, and their files are not served; an admin (unarmed custodian)
//!   gets all three; a stranger is still refused AID06 by all three;
//! * the registration records the group the snapshot document names, refuses
//!   a malformed or unknown one 22023 writing nothing, fills a group-less
//!   snapshot of the same state once, and never moves a recorded one;
//! * the guard: a recorded group never changes or clears (55000), for every
//!   role; group-less to a group is allowed (the maintenance backfill path);
//! * 388 refuses to apply over a body it was not written from, and its undo
//!   restores every body it re-stated and drops the column.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{AgentIdentityRepository, AgentRepository, IdentityRegistration, PromptFile};
use serde_json::json;
use sqlx::PgPool;
use std::collections::BTreeMap;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const ATTESTOR: &str = "epigraph_identity_attestor";
const REGISTER_SIG: &str =
    "public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)";
const HISTORY_SIG: &str = "public.epigraph_agent_prompt_history(uuid)";
const META_SIG: &str =
    "public.epigraph_agent_prompt_history_meta(uuid, integer, uuid, timestamptz, uuid, integer)";
const BLOB_SIG: &str = "public.epigraph_agent_prompt_history_blob(uuid, bytea)";
const GUARD_SIG: &str = "public.epigraph_agent_prompt_snapshots_guard()";
const RESTATED: [&str; 5] = [REGISTER_SIG, HISTORY_SIG, META_SIG, BLOB_SIG, GUARD_SIG];

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    out
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

async fn human_operator(pool: &PgPool) -> Uuid {
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(random32().as_slice())
        .execute(pool)
        .await
        .expect("seed operator agent");
    fixture::make_human_operator(pool, agent).await;
    agent
}

async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let out = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_operator(&mut conn, agent, operator).await;
        (conn, r)
    })
    .await
    .expect("the maintenance role links the agent");
    assert!(out.link_live, "CALIBRATION: the manual link is live");
}

/// The identity `key` in `folder`, naming `group`, storing `group_file` as
/// its group CLAUDE.md.
fn identity(
    key: [u8; 32],
    parent: Option<Uuid>,
    folder: &str,
    group: Option<Uuid>,
    group_file: &str,
) -> IdentityRegistration {
    IdentityRegistration {
        identity_pubkey: key,
        parent_agent_id: parent,
        model: "model-x".into(),
        prompt_hash: blake3::hash(&key).to_hex().to_string(),
        context_key: folder.into(),
        group_id: group,
        signing_pubkey: None,
        parts: BTreeMap::from([(
            "group_claude_md".to_string(),
            PromptFile::Stored(group_file.as_bytes().to_vec()),
        )]),
        in_prompt: json!({"group_claude_md": true}),
        host_meta: json!({}),
    }
}

async fn register(
    pool: &PgPool,
    reg: &IdentityRegistration,
) -> Result<epigraph_db::IdentityRegistered, String> {
    let reg = reg.clone();
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r = AgentIdentityRepository::register(&mut conn, &reg).await;
        (conn, r)
    })
    .await
    .map_err(|e| e.to_string())
}

/// A raw snapshot document through the definer, as the attestor: the
/// SQLSTATE of the refusal, or `None` when it registered.
async fn register_raw(
    pool: &PgPool,
    key: [u8; 32],
    folder: &str,
    doc: serde_json::Value,
) -> Option<String> {
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r = sqlx::query(
            "SELECT * FROM public.epigraph_register_agent_identity($1, NULL, 'model-x', $2, $3, \
             NULL, $4)",
        )
        .bind(key.as_slice())
        .bind(blake3::hash(&key).to_hex().to_string())
        .bind(folder)
        .bind(doc)
        .fetch_all(&mut *conn)
        .await;
        (conn, r.err().and_then(|e| sqlstate(&e)))
    })
    .await
}

/// `sql` (`$1` = the agent, `$2` = a key when it takes one) on an
/// `epigraph_app` session stamped with `principal`: the rows as
/// `(snapshot_id, folder)` (276's content rows as `(None, None)`), or the
/// refusal's SQLSTATE.
async fn read_as(
    pool: &PgPool,
    sql: &'static str,
    principal: Uuid,
    agent: Uuid,
    key: Option<Vec<u8>>,
) -> Result<Vec<(Option<Uuid>, Option<String>)>, String> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
            .bind(principal.to_string())
            .execute(&mut *conn)
            .await
            .expect("set principal");
        let mut q = sqlx::query_as::<_, (Option<Uuid>, Option<String>)>(sql).bind(agent);
        if let Some(k) = key {
            q = q.bind(k);
        }
        let r = q.fetch_all(&mut *conn).await;
        sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
            .execute(&mut *conn)
            .await
            .expect("unset principal");
        (conn, r)
    })
    .await
    .map_err(|e| sqlstate(&e).unwrap_or_else(|| e.to_string()))
}

const ROWS_161: &str =
    "SELECT snapshot_id, context_key FROM public.epigraph_agent_prompt_history($1)";
const ROWS_268: &str = "SELECT snapshot_id, group_folder \
                          FROM public.epigraph_agent_prompt_history_meta(\
                               $1, NULL, NULL, NULL, NULL, NULL)";
const FILE_276: &str = "SELECT NULL::uuid, NULL::text \
                          FROM public.epigraph_agent_prompt_history_blob($1, $2)";

fn folders(rows: &[(Option<Uuid>, Option<String>)]) -> Vec<String> {
    let mut f: Vec<String> = rows.iter().filter_map(|r| r.1.clone()).collect();
    f.sort();
    f
}

/// One shared identity with a snapshot in A (written by `operator`), in B
/// (where `operator` is a reader member only) and with no group; and a child
/// of it in A. Returns `(parent, child, group_a)`.
async fn shared_identity(pool: &PgPool, operator: Uuid, b_admin: Uuid) -> (Uuid, Uuid, Uuid) {
    let a = fixture::verb_team_group(pool, "group A", operator).await;
    let b = fixture::verb_team_group(pool, "group B", b_admin).await;
    fixture::verb_team_group_add(pool, b, operator, "reader").await;
    let key = random32();
    let pa = register(pool, &identity(key, None, "g-a", Some(a), "rules of A\n"))
        .await
        .expect("register in A");
    let pb = register(pool, &identity(key, None, "g-b", Some(b), "rules of B\n"))
        .await
        .expect("register in B");
    let pn = register(
        pool,
        &identity(key, None, "g-none", None, "rules of none\n"),
    )
    .await
    .expect("register with no group");
    assert!(
        pa.agent_id == pb.agent_id && pb.agent_id == pn.agent_id,
        "CALIBRATION: one identity, three snapshots"
    );
    link(pool, pa.agent_id, operator).await;
    let child = register(
        pool,
        &identity(
            random32(),
            Some(pa.agent_id),
            "g-a",
            Some(a),
            "rules of A\n",
        ),
    )
    .await
    .expect("register the child");
    assert!(child.link_live, "CALIBRATION: the child inherits the link");
    let writes: (bool, bool) = sqlx::query_as(
        "SELECT public.epigraph_operator_writes_group($1, $2), \
                public.epigraph_operator_writes_group($1, $3)",
    )
    .bind(operator)
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("writes_group");
    assert_eq!(
        writes,
        (true, false),
        "CALIBRATION: the operator writes A, not B"
    );
    (pa.agent_id, child.agent_id, a)
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_reader_shows_a_non_admin_only_snapshots_of_groups_it_writes(pool: PgPool) {
    let operator = human_operator(&pool).await;
    let b_admin = human_operator(&pool).await;
    let custodian = human_operator(&pool).await;
    let stranger = human_operator(&pool).await;
    fixture::make_custodian(&pool, custodian).await;
    let (parent, child, _a) = shared_identity(&pool, operator, b_admin).await;
    let key = |s: &str| blake3::hash(s.as_bytes()).as_bytes().to_vec();

    // CONTROL: the admin lists all three of the parent's snapshots (and the
    // child's, in A), by both listings, and reads every file.
    for sql in [ROWS_161, ROWS_268] {
        let admin = read_as(&pool, sql, custodian, parent, None)
            .await
            .expect("the admin reads");
        assert_eq!(
            folders(&admin),
            ["g-a", "g-a", "g-b", "g-none"],
            "admin: {sql}"
        );
    }
    for file in ["rules of A\n", "rules of B\n", "rules of none\n"] {
        let got = read_as(&pool, FILE_276, custodian, parent, Some(key(file)))
            .await
            .expect("the admin reads the file");
        assert_eq!(got.len(), 1, "the admin reads {file:?}");
    }

    // The operator: A only (the parent's A snapshot and the child's), through
    // the parent and through the child.
    for sql in [ROWS_161, ROWS_268] {
        for (via, agent) in [("the parent", parent), ("the child", child)] {
            let rows = read_as(&pool, sql, operator, agent, None)
                .await
                .expect("the operator reads");
            assert_eq!(folders(&rows), ["g-a", "g-a"], "operator via {via}: {sql}");
        }
    }
    for agent in [parent, child] {
        let a = read_as(&pool, FILE_276, operator, agent, Some(key("rules of A\n")))
            .await
            .expect("the operator reads A's file");
        assert_eq!(a.len(), 1, "A's file is served");
        for hidden in ["rules of B\n", "rules of none\n"] {
            let got = read_as(&pool, FILE_276, operator, agent, Some(key(hidden)))
                .await
                .expect("an unnamed key is no row, not a refusal");
            assert!(got.is_empty(), "{hidden:?} is not served to the operator");
        }
    }

    // A stranger is still refused AID06 by every reader.
    for (sql, k) in [
        (ROWS_161, None),
        (ROWS_268, None),
        (FILE_276, Some(key("rules of A\n"))),
    ] {
        let err = read_as(&pool, sql, stranger, parent, k)
            .await
            .expect_err("a stranger is refused");
        assert_eq!(err, "AID06", "{sql}");
    }
}

/// A readable member whose snapshots are all in groups the caller does not
/// write is listed as a member with no snapshot (the shape of one that never
/// registered), not omitted and not refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_with_only_hidden_snapshots_is_listed_without_them(pool: PgPool) {
    let operator = human_operator(&pool).await;
    let b_admin = human_operator(&pool).await;
    let b = fixture::verb_team_group(&pool, "group B", b_admin).await;
    let only_b = register(
        &pool,
        &identity(random32(), None, "g-b", Some(b), "B only\n"),
    )
    .await
    .expect("register in B");
    link(&pool, only_b.agent_id, operator).await;
    for sql in [ROWS_161, ROWS_268] {
        let rows = read_as(&pool, sql, operator, only_b.agent_id, None)
            .await
            .expect("the operator is admitted");
        assert_eq!(rows, vec![(None, None)], "{sql}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_registration_records_the_group_once(pool: PgPool) {
    let operator = human_operator(&pool).await;
    let a = fixture::verb_team_group(&pool, "group A", operator).await;
    let b = fixture::verb_team_group(&pool, "group B", operator).await;
    let group_of = |snapshot: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<Uuid>>(
                "SELECT group_id FROM agent_prompt_snapshots WHERE id = $1",
            )
            .bind(snapshot)
            .fetch_one(&pool)
            .await
            .expect("the snapshot")
        }
    };

    // Recorded at first registration.
    let key = random32();
    let first = register(&pool, &identity(key, None, "g-1", Some(a), "one\n"))
        .await
        .expect("register");
    assert_eq!(group_of(first.snapshot_id).await, Some(a));
    let audit: (Option<String>, Option<bool>) = sqlx::query_as(
        "SELECT details ->> 'group_id', (details ->> 'group_recorded')::boolean \
           FROM security_events WHERE event_type = 'agent.identity_registered' \
            AND agent_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(first.agent_id)
    .fetch_one(&pool)
    .await
    .expect("the audit row");
    assert_eq!(audit, (Some(a.to_string()), Some(true)));
    // The same state again with ANOTHER group, and with none: kept.
    for again in [Some(b), None] {
        let r = register(&pool, &identity(key, None, "g-1", again, "one\n"))
            .await
            .expect("re-register");
        assert_eq!(r.snapshot_id, first.snapshot_id, "the same state");
        assert_eq!(
            group_of(first.snapshot_id).await,
            Some(a),
            "kept ({again:?})"
        );
    }
    // The host naming ANOTHER group is audited once per such registration,
    // with the STORED group as `group_id` and the named one as `group_sent`;
    // naming none is no mismatch.
    let mismatches: Vec<(Option<String>, Option<String>, Option<bool>)> = sqlx::query_as(
        "SELECT details ->> 'group_id', details ->> 'group_sent', \
                (details ->> 'group_recorded')::boolean \
           FROM security_events WHERE event_type = 'agent.identity_registered' \
            AND agent_id = $1 AND (details ->> 'group_mismatch')::boolean",
    )
    .bind(first.agent_id)
    .fetch_all(&pool)
    .await
    .expect("the mismatch audit");
    assert_eq!(
        mismatches,
        vec![(Some(a.to_string()), Some(b.to_string()), Some(false))],
        "the mismatch is audited with the stored group"
    );

    // Recorded with no group, then the host names one: filled, once.
    let key2 = random32();
    let bare = register(&pool, &identity(key2, None, "g-2", None, "two\n"))
        .await
        .expect("register with no group");
    assert_eq!(group_of(bare.snapshot_id).await, None);
    let filled = register(&pool, &identity(key2, None, "g-2", Some(b), "two\n"))
        .await
        .expect("re-register naming the group");
    assert_eq!(filled.snapshot_id, bare.snapshot_id);
    assert!(!filled.snapshot_created);
    assert_eq!(group_of(bare.snapshot_id).await, Some(b), "filled");
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'agent.identity_registered' \
            AND agent_id = $1 AND (details ->> 'group_recorded')::boolean",
    )
    .bind(bare.agent_id)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(recorded, 1, "the fill is audited");
    register(&pool, &identity(key2, None, "g-2", Some(a), "two\n"))
        .await
        .expect("re-register naming another group");
    assert_eq!(group_of(bare.snapshot_id).await, Some(b), "never moved");

    // Refused, nothing written: malformed, and unknown.
    let doc = |group: serde_json::Value| {
        json!({"identity_md": null, "global_claude_md": null, "group_claude_md": null,
               "learned_md": null, "in_prompt": {}, "group_id": group})
    };
    for (what, group) in [
        ("a number", json!(7)),
        ("not a uuid", json!("group-a")),
        ("an unknown group", json!(Uuid::new_v4().to_string())),
    ] {
        let fresh = random32();
        assert_eq!(
            register_raw(&pool, fresh, "g-bad", doc(group))
                .await
                .as_deref(),
            Some("22023"),
            "{what}"
        );
        let written: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE public_key = $1)")
                .bind(fresh.as_slice())
                .fetch_one(&pool)
                .await
                .expect("agents");
        assert!(!written, "{what}: nothing written");
    }
    // CONTROL: the same document with a known group, and with null, registers.
    assert_eq!(
        register_raw(&pool, random32(), "g-ok", doc(json!(a.to_string()))).await,
        None
    );
    assert_eq!(
        register_raw(&pool, random32(), "g-ok", doc(json!(null))).await,
        None
    );
}

/// A recorded group never changes and is never cleared, on the superuser and
/// the maintenance session alike; a group-less snapshot takes a group
/// (CALIBRATION: the maintenance session can update the column at all).
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_group_never_changes(pool: PgPool) {
    let operator = human_operator(&pool).await;
    let a = fixture::verb_team_group(&pool, "group A", operator).await;
    let b = fixture::verb_team_group(&pool, "group B", operator).await;
    let bare = register(&pool, &identity(random32(), None, "g-n", None, "n\n"))
        .await
        .expect("register");
    let set_as = |role: Option<&'static str>, group: Option<Uuid>| {
        let pool = pool.clone();
        let snapshot = bare.snapshot_id;
        async move {
            let sql = "UPDATE agent_prompt_snapshots SET group_id = $1 WHERE id = $2";
            match role {
                None => sqlx::query(sql)
                    .bind(group)
                    .bind(snapshot)
                    .execute(&pool)
                    .await
                    .map(|r| r.rows_affected())
                    .map_err(|e| sqlstate(&e)),
                Some(role) => fixture::as_role(&pool, role, |mut conn| async move {
                    let r = sqlx::query(sql)
                        .bind(group)
                        .bind(snapshot)
                        .execute(&mut *conn)
                        .await;
                    (conn, r)
                })
                .await
                .map(|r| r.rows_affected())
                .map_err(|e| sqlstate(&e)),
            }
        }
    };
    assert_eq!(
        set_as(Some("epigraph_maintenance"), Some(a)).await,
        Ok(1),
        "CALIBRATION: the maintenance session records a group on a group-less snapshot"
    );
    for role in [None, Some("epigraph_maintenance")] {
        for to in [Some(b), None] {
            assert_eq!(
                set_as(role, to).await,
                Err(Some("55000".into())),
                "{role:?}: {to:?}"
            );
        }
    }
    let now: Option<Uuid> =
        sqlx::query_scalar("SELECT group_id FROM agent_prompt_snapshots WHERE id = $1")
            .bind(bare.snapshot_id)
            .fetch_one(&pool)
            .await
            .expect("snapshot");
    assert_eq!(now, Some(a));
}

// ─────────────────────────────────────────────────────────────────────────
// The migration's precondition and its undo
// ─────────────────────────────────────────────────────────────────────────

fn up_to_below(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| format!("{e:?}"));
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

async fn applied(pool: &PgPool, version: i64) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
        .bind(version)
        .fetch_one(pool)
        .await
        .expect("_sqlx_migrations")
}

/// `(md5(prosrc), owner, acl)` of each re-stated function.
async fn bodies(pool: &PgPool) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    for sig in RESTATED {
        out.push(
            sqlx::query_as(
                "SELECT md5(p.prosrc), r.rolname::text, p.proacl::text \
                   FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
                  WHERE p.oid = to_regprocedure($1)",
            )
            .bind(sig)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("{sig}: {e}")),
        );
    }
    out
}

async fn has_column(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'agent_prompt_snapshots' \
            AND column_name = 'group_id')",
    )
    .fetch_one(pool)
    .await
    .expect("columns")
}

/// Over a body it was not written from (the file read plus one comment line,
/// standing in for a re-statement applied in between) 388 refuses 55000
/// naming it and applies nothing. POSITIVE CONTROL: over the exact body it
/// applies.
#[sqlx::test(migrations = false)]
async fn migration_388_refuses_to_restate_a_body_it_was_not_written_from(pool: PgPool) {
    migrate(&pool, &up_to_below(388))
        .await
        .expect("migrate below 388");
    let src: String =
        sqlx::query_scalar("SELECT prosrc FROM pg_proc WHERE oid = to_regprocedure($1)")
            .bind(BLOB_SIG)
            .fetch_one(&pool)
            .await
            .expect("276's body");
    let rebody = |body: String| {
        let pool = pool.clone();
        async move {
            assert!(!body.contains("$body$"));
            sqlx::raw_sql(&format!(
                "CREATE OR REPLACE FUNCTION public.epigraph_agent_prompt_history_blob(\
                     p_agent uuid, p_blob_hash bytea) RETURNS TABLE (content bytea) \
                 LANGUAGE plpgsql STABLE SECURITY DEFINER \
                 SET search_path = pg_catalog, pg_temp AS $body${body}$body$"
            ))
            .execute(&pool)
            .await
            .expect("re-body 276");
        }
    };
    rebody(format!("{src}-- an out-of-order re-statement\n")).await;
    let err = migrate(&pool, &up_to_below(389))
        .await
        .expect_err("388 refuses a body it was not written from");
    assert!(
        err.contains("55000") && err.contains("epigraph_agent_prompt_history_blob"),
        "the refusal names the body: {err}"
    );
    assert!(!applied(&pool, 388).await, "a refused 388 is not recorded");
    assert!(!has_column(&pool).await, "a refused 388 changes nothing");

    rebody(src).await;
    migrate(&pool, &up_to_below(389))
        .await
        .expect("over the exact bodies, 388 applies");
    assert!(has_column(&pool).await);
}

/// The undo restores the five bodies (md5, owner and ACL) as they were below
/// 388 and drops the column; a second run changes nothing.
#[sqlx::test(migrations = false)]
async fn the_388_undo_restores_every_body_and_drops_the_column(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/388-undo.sql");
    migrate(&pool, &up_to_below(388))
        .await
        .expect("migrate below 388");
    let before = bodies(&pool).await;
    migrate(&pool, &up_to_below(389)).await.expect("apply 388");
    let after = bodies(&pool).await;
    for (i, sig) in RESTATED.iter().enumerate() {
        assert_ne!(after[i].0, before[i].0, "CALIBRATION: 388 re-states {sig}");
        assert_eq!(
            (&after[i].1, &after[i].2),
            (&before[i].1, &before[i].2),
            "388 keeps {sig}'s owner and ACL"
        );
    }
    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert_eq!(
            bodies(&pool).await,
            before,
            "run {run}: the bodies below 388"
        );
        assert!(!has_column(&pool).await, "run {run}: the column is gone");
    }
}
