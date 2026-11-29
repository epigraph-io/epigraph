//! Migration 366 (backlog b7354adc): a document ingest's recorded entry,
//! `paper_ingest_records`, its recorder `epigraph_record_paper_ingest` and
//! its reader `epigraph_paper_ingest_records`.
//!
//! * the catalog shape: both functions SECURITY DEFINER, owned by
//!   `epigraph_maintenance`, on 172's `pg_catalog, pg_temp` path,
//!   EXECUTE-able by the application and maintenance roles and not by
//!   PUBLIC; the table FORCEd and closed to the application role;
//! * the reader's snapshot gate is 161's (the admin assignment token for
//!   token, as 199 copies it);
//! * the recorder computes the human and the snapshot itself, keeps the
//!   first record of a (paper, agent) pair, and refuses another principal,
//!   a paper and a workflow the session may not read;
//! * the reader answers only a session that may read the paper, and returns
//!   the snapshot only behind the gate (or `p_open`).
//!
//! Every call runs on a session whose `session_user` IS `epigraph_app`
//! (`SET SESSION AUTHORIZATION`), stamped with the principal and groups under
//! test: on the superuser connection `epigraph_bypass()` is true and every
//! caller would pass every check. Fixture rows are seeded on the superuser
//! connection.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{DateTime, Utc};
use epigraph_db::AgentRepository;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const RECORDER: &str = "public.epigraph_record_paper_ingest(uuid, uuid, uuid, text)";
const READER: &str = "public.epigraph_paper_ingest_records(uuid, uuid[], boolean)";
const ATTESTOR: &str = "epigraph_identity_attestor";
const WORLD: &str = "00000000-0000-0000-0000-000000000000";

fn random32() -> Vec<u8> {
    [
        Uuid::new_v4().as_bytes().as_slice(),
        Uuid::new_v4().as_bytes().as_slice(),
    ]
    .concat()
}

async fn human_operator(pool: &PgPool) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, "human").await;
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

/// A registered identity through the attestor role: `(agent, snapshot)`.
async fn register(pool: &PgPool, group: &str) -> (Uuid, Uuid) {
    let pubkey = random32();
    let hash = blake3::hash(&pubkey).to_hex().to_string();
    let signing = random32();
    let group = group.to_string();
    let snap: Value = json!({
        "identity_md": null, "global_claude_md": null, "group_claude_md": null,
        "learned_md": null,
        "in_prompt": {"identity_md": false, "global_claude_md": false,
                      "group_claude_md": false, "learned_md": false},
        "runner_version": "runner-test", "host_sha": null
    });
    fixture::as_role(pool, ATTESTOR, |mut conn| async move {
        let r: (Uuid, Uuid) = sqlx::query_as(
            "SELECT agent_id, snapshot_id \
               FROM public.epigraph_register_agent_identity($1, NULL, 'model-r', $2, $3, $4, $5)",
        )
        .bind(&pubkey)
        .bind(&hash)
        .bind(&group)
        .bind(&signing)
        .bind(&snap)
        .fetch_one(&mut *conn)
        .await
        .expect("the attestor registers");
        (conn, r)
    })
    .await
}

async fn paper(pool: &PgPool, doi: &str, visibility: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A fixture paper', $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(visibility)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed paper")
}

async fn workflow(pool: &PgPool, name: &str, visibility: &str, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', $3, $4)",
    )
    .bind(id)
    .bind(format!("{name}-{id}"))
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed workflow");
    id
}

fn world() -> Uuid {
    Uuid::parse_str(WORLD).expect("world")
}

/// Stamp an `epigraph_app` session: principal and read groups ('' = none;
/// ALWAYS set, since a session setting survives on a pooled connection).
async fn stamp(conn: &mut sqlx::PgConnection, principal: Option<Uuid>, groups: &[Uuid]) {
    let groups = groups
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false)",
    )
    .bind(principal.map(|p| p.to_string()).unwrap_or_default())
    .bind(groups)
    .execute(&mut *conn)
    .await
    .expect("stamp the session");
}

/// The recorder on an `epigraph_app` session: `Ok(inserted)` or the SQLSTATE.
async fn record_as(
    pool: &PgPool,
    principal: Option<Uuid>,
    groups: Vec<Uuid>,
    paper: Uuid,
    agent: Uuid,
    workflow: Option<Uuid>,
) -> Result<bool, String> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, principal, &groups).await;
        let r = sqlx::query_scalar::<_, bool>(
            "SELECT public.epigraph_record_paper_ingest($1, $2, $3, 'ingest_document')",
        )
        .bind(paper)
        .bind(agent)
        .bind(workflow)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            e.as_database_error()
                .and_then(|d| d.code())
                .map(|c| c.to_string())
                .unwrap_or_else(|| e.to_string())
        });
        (conn, r)
    })
    .await
}

/// `(ingested_by, human_id, workflow_id, snapshot_id, model)`.
type ReadRow = (
    Uuid,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
);

/// The reader on an `epigraph_app` session.
async fn read_as(
    pool: &PgPool,
    principal: Option<Uuid>,
    groups: Vec<Uuid>,
    paper: Uuid,
    agents: Vec<Uuid>,
    open: bool,
) -> Vec<ReadRow> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, principal, &groups).await;
        let rows: Vec<ReadRow> = sqlx::query_as(
            "SELECT ingested_by, human_id, workflow_id, snapshot_id, model \
               FROM public.epigraph_paper_ingest_records($1, $2, $3)",
        )
        .bind(paper)
        .bind(&agents)
        .bind(open)
        .fetch_all(&mut *conn)
        .await
        .expect("the reader never raises for a refused caller");
        (conn, rows)
    })
    .await
}

#[derive(sqlx::FromRow)]
struct Catalog {
    prosecdef: bool,
    owner: String,
    proconfig: Option<Vec<String>>,
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_definers_are_owned_pinned_and_granted_and_the_table_is_closed(pool: PgPool) {
    for sig in [RECORDER, READER] {
        let c: Catalog = sqlx::query_as(
            "SELECT p.prosecdef, r.rolname::text AS owner, p.proconfig \
               FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
              WHERE p.oid = to_regprocedure($1)",
        )
        .bind(sig)
        .fetch_optional(&pool)
        .await
        .expect("pg_proc")
        .unwrap_or_else(|| panic!("{sig} must exist (migration 366)"));
        assert!(c.prosecdef, "{sig}: SECURITY DEFINER");
        assert_eq!(c.owner, "epigraph_maintenance", "{sig}: owner");
        assert_eq!(
            c.proconfig,
            Some(vec!["search_path=pg_catalog, pg_temp".to_string()]),
            "{sig}: 172's path"
        );
        for (role, expected) in [
            ("public", false),
            ("epigraph_app", true),
            ("epigraph_maintenance", true),
        ] {
            let can: bool = sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
                .bind(role)
                .bind(sig)
                .fetch_one(&pool)
                .await
                .expect("privilege");
            assert_eq!(can, expected, "{sig}: {role} EXECUTE");
        }
    }
    let (forced, enabled): (bool, bool) = sqlx::query_as(
        "SELECT relforcerowsecurity, relrowsecurity FROM pg_class \
          WHERE oid = 'public.paper_ingest_records'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_class");
    assert!(forced && enabled, "row security ENABLEd and FORCEd");
    for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"] {
        let has: bool = sqlx::query_scalar("SELECT has_table_privilege('epigraph_app', $1, $2)")
            .bind("public.paper_ingest_records")
            .bind(privilege)
            .fetch_one(&pool)
            .await
            .expect("privilege");
        assert!(
            !has,
            "epigraph_app holds {privilege} on paper_ingest_records"
        );
    }
    let direct = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let r = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM public.paper_ingest_records")
            .fetch_one(&mut *conn)
            .await;
        (conn, r)
    })
    .await;
    let code = direct
        .expect_err("the application role reads no record directly")
        .as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.to_string());
    assert_eq!(code.as_deref(), Some("42501"));
}

/// 161's admin assignment, `v_admin := ... END);`, appears in the reader's
/// body token for token (whitespace removed), with 161's operator test, so
/// the snapshot gates cannot drift apart silently.
#[sqlx::test(migrations = "../../migrations")]
async fn the_readers_admin_test_is_the_text_of_161s(pool: PgPool) {
    async fn body(pool: &PgPool, sig: &str) -> String {
        let src: String =
            sqlx::query_scalar("SELECT prosrc FROM pg_proc WHERE oid = to_regprocedure($1)")
                .bind(sig)
                .fetch_one(pool)
                .await
                .expect("prosrc");
        src.split_whitespace().collect()
    }
    let history = body(&pool, "public.epigraph_agent_prompt_history(uuid)").await;
    let reader = body(&pool, READER).await;
    let start = history.find("v_admin:=").expect("161 assigns v_admin");
    let len = history[start..].find("END);").expect("ends the CASE") + "END);".len();
    let gate = &history[start..start + len];
    assert!(
        gate.contains("epigraph_is_instance_admin") && gate.contains("epigraph_is_elevated"),
        "CALIBRATION: the extracted text is the admin test: {gate}"
    );
    assert!(reader.contains(gate), "366's admin test is 161's: {gate}");
    assert!(
        reader.contains("public.epigraph_human_of(r.agent,false)ISNOTDISTINCTFROMv_principal"),
        "366's operator test is 161's, on the record's agent"
    );
}

/// The recorder writes the human the agent is bound to and the snapshot it
/// is running NOW, computed by the definer (the caller names neither), with
/// the workflow and the tool; a second call for the same (paper, agent)
/// keeps the first record and returns false.
#[sqlx::test(migrations = "../../migrations")]
async fn the_recorder_computes_the_human_and_snapshot_and_keeps_the_first(pool: PgPool) {
    let operator = human_operator(&pool).await;
    let (agent, snapshot) = register(&pool, "g-record").await;
    link(&pool, agent, operator).await;
    let doc = paper(&pool, "10.5555/record-first", "public", world()).await;
    let flow = workflow(&pool, "record-flow", "public", world()).await;
    let other_flow = workflow(&pool, "record-flow-2", "public", world()).await;

    let before: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .expect("now");
    assert_eq!(
        record_as(&pool, Some(agent), vec![], doc, agent, Some(flow)).await,
        Ok(true),
        "the first ingest is recorded"
    );
    assert_eq!(
        record_as(&pool, Some(agent), vec![], doc, agent, Some(other_flow)).await,
        Ok(false),
        "a re-run records nothing"
    );
    let row: (
        Option<Uuid>,
        Option<Uuid>,
        Option<Uuid>,
        String,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT human_id, prompt_snapshot_id, workflow_id, tool, ingested_at \
           FROM paper_ingest_records WHERE paper_id = $1 AND ingested_by = $2",
    )
    .bind(doc)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("one record");
    assert_eq!(row.0, Some(operator), "the bound human, from 199");
    assert_eq!(row.1, Some(snapshot), "the running snapshot, from 199");
    assert_eq!(row.2, Some(flow), "the FIRST record's workflow is kept");
    assert_eq!(row.3, "ingest_document");
    assert!(row.4 >= before, "recorded at the ingest");

    // An unlinked agent with no snapshot: both NULL.
    let (plain, _) = fixture::seed_agent_with_group(&pool, "plain").await;
    assert_eq!(
        record_as(&pool, Some(plain), vec![], doc, plain, None).await,
        Ok(true)
    );
    let bare: (Option<Uuid>, Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT human_id, prompt_snapshot_id, workflow_id \
           FROM paper_ingest_records WHERE paper_id = $1 AND ingested_by = $2",
    )
    .bind(doc)
    .bind(plain)
    .fetch_one(&pool)
    .await
    .expect("the plain record");
    assert_eq!(bare, (None, None, None));
}

/// The recorder refuses 42501: a record for another principal than the
/// session's, of a paper the session may not read, or naming a workflow the
/// session may not read; and writes nothing on each.
#[sqlx::test(migrations = "../../migrations")]
async fn the_recorder_refuses_another_principal_and_unreadable_rows(pool: PgPool) {
    let (agent, own_group) = fixture::seed_agent_with_group(&pool, "recorder").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "other").await;
    let public_doc = paper(&pool, "10.5555/record-public", "public", world()).await;
    let their_doc = paper(&pool, "10.5555/record-theirs", "group", other_group).await;
    let their_flow = workflow(&pool, "their-flow", "group", other_group).await;
    let own_flow = workflow(&pool, "own-flow", "group", own_group).await;

    assert_eq!(
        record_as(&pool, Some(agent), vec![own_group], public_doc, other, None).await,
        Err("42501".to_string()),
        "another principal's ingest"
    );
    assert_eq!(
        record_as(&pool, Some(agent), vec![own_group], their_doc, agent, None).await,
        Err("42501".to_string()),
        "a paper the session may not read"
    );
    assert_eq!(
        record_as(
            &pool,
            Some(agent),
            vec![own_group],
            public_doc,
            agent,
            Some(their_flow)
        )
        .await,
        Err("42501".to_string()),
        "a workflow the session may not read"
    );
    let none: i64 = sqlx::query_scalar("SELECT count(*) FROM paper_ingest_records")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(none, 0, "a refusal writes nothing");

    // CONTROL: the same agent's own readable paper and workflow pass.
    assert_eq!(
        record_as(
            &pool,
            Some(agent),
            vec![own_group],
            public_doc,
            agent,
            Some(own_flow)
        )
        .await,
        Ok(true)
    );
    assert_eq!(
        record_as(
            &pool,
            Some(other),
            vec![other_group],
            their_doc,
            other,
            None
        )
        .await,
        Ok(true),
        "CONTROL: a member records its group's paper"
    );
}

/// The reader: no row to a session that may not read the paper; to a reader
/// the agent, human and workflow, and the snapshot only to the agent's human
/// and an admin (or to anyone with `p_open`).
#[sqlx::test(migrations = "../../migrations")]
async fn the_reader_gates_the_paper_and_the_snapshot(pool: PgPool) {
    let operator = human_operator(&pool).await;
    let stranger = human_operator(&pool).await;
    let custodian = human_operator(&pool).await;
    fixture::make_custodian(&pool, custodian).await;
    let (agent, snapshot) = register(&pool, "g-read").await;
    link(&pool, agent, operator).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "member").await;
    let public_doc = paper(&pool, "10.5555/read-public", "public", world()).await;
    let group_doc = paper(&pool, "10.5555/read-group", "group", group).await;
    let flow = workflow(&pool, "read-flow", "public", world()).await;
    assert_eq!(
        record_as(&pool, Some(agent), vec![], public_doc, agent, Some(flow)).await,
        Ok(true)
    );
    assert_eq!(
        record_as(&pool, Some(member), vec![group], group_doc, member, None).await,
        Ok(true)
    );

    let mine = read_as(
        &pool,
        Some(operator),
        vec![],
        public_doc,
        vec![agent],
        false,
    )
    .await;
    assert_eq!(
        mine,
        vec![(
            agent,
            Some(operator),
            Some(flow),
            Some(snapshot),
            Some("model-r".to_string())
        )],
        "the agent's human sees the whole record"
    );
    let admin = read_as(
        &pool,
        Some(custodian),
        vec![],
        public_doc,
        vec![agent],
        false,
    )
    .await;
    assert_eq!(admin, mine, "an admin sees the snapshot");
    let theirs = read_as(
        &pool,
        Some(stranger),
        vec![],
        public_doc,
        vec![agent],
        false,
    )
    .await;
    assert_eq!(
        theirs,
        vec![(agent, Some(operator), Some(flow), None, None)],
        "a stranger sees the agent, human and workflow, and no snapshot"
    );
    let agent_itself = read_as(&pool, Some(agent), vec![], public_doc, vec![agent], false).await;
    assert_eq!(
        agent_itself, theirs,
        "the agent itself is not in 161's audience"
    );
    let open = read_as(&pool, Some(stranger), vec![], public_doc, vec![agent], true).await;
    assert_eq!(open, mine, "p_open returns the snapshot to every reader");
    assert!(
        read_as(
            &pool,
            Some(operator),
            vec![],
            public_doc,
            vec![member],
            false
        )
        .await
        .is_empty(),
        "only the asked agents' records"
    );

    assert!(
        read_as(&pool, Some(stranger), vec![], group_doc, vec![member], true)
            .await
            .is_empty(),
        "no record of a paper the session may not read, even open"
    );
    let seen = read_as(
        &pool,
        Some(member),
        vec![group],
        group_doc,
        vec![member],
        false,
    )
    .await;
    assert_eq!(
        seen.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![member],
        "CONTROL: a member of the paper's group reads its record"
    );
}

/// The reader names a recorded workflow only to a session that may read it
/// (183's `workflows_read` arms, inside the definer): a group's private
/// workflow recorded on a PUBLIC paper is NULL to every other reader of the
/// paper, even with `p_open`, whichever caller of the reader asks. The rest of
/// the record is unchanged.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reader_names_a_workflow_only_to_its_readers(pool: PgPool) {
    let stranger = human_operator(&pool).await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "flow-member").await;
    let public_doc = paper(&pool, "10.5555/read-flow-public", "public", world()).await;
    let team_flow = workflow(&pool, "team-flow", "group", group).await;
    assert_eq!(
        record_as(
            &pool,
            Some(member),
            vec![group],
            public_doc,
            member,
            Some(team_flow)
        )
        .await,
        Ok(true)
    );

    let seen = read_as(
        &pool,
        Some(member),
        vec![group],
        public_doc,
        vec![member],
        true,
    )
    .await;
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        seen[0].2,
        Some(team_flow),
        "CONTROL: a member of the workflow's group is named it"
    );
    for open in [false, true] {
        let theirs = read_as(
            &pool,
            Some(stranger),
            vec![],
            public_doc,
            vec![member],
            open,
        )
        .await;
        assert_eq!(
            theirs.len(),
            1,
            "the stranger still reads the record: {theirs:?}"
        );
        assert_eq!(theirs[0].0, member, "{theirs:?}");
        assert_eq!(
            theirs[0].2, None,
            "a stranger is not named a group's private workflow (p_open = {open})"
        );
    }
}
