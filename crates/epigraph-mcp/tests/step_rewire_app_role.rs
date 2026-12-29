//! `add_step`'s mid-chain `step_follows` rewire and `delete_step`'s soft
//! delete, driven through the MCP tools on the APPLICATION ROLE.
//!
//! # Why
//!
//! Under row security an UPDATE or DELETE whose USING clause refuses a row
//! matches ZERO rows and reports success. The rewire deletes `prev -> next`
//! and inserts `prev -> step` and `step -> next`; if the DELETE matched
//! nothing, the two INSERTs still landed and `prev` then had two successors: a
//! FORKED chain, which `ordered_steps` walks down one branch of (`LIMIT 1`),
//! appending the other as an orphan. The tools stamp their transaction as the
//! `workflow-ingest-system` agent, so a chain edge that agent may not delete
//! -- a legacy workflow whose steps are world-owned public claims, which no
//! session writes -- is exactly that case. `delete_step`'s `UPDATE claims SET
//! truth_value` has the same shape: on a step claim the stamp cannot write, it
//! changed nothing and reported the new truth value.
//!
//! Both pools of the server are downgraded to `epigraph_app` (see
//! `writer_owned_attach_app_role.rs` for why a superuser pool proves nothing
//! here); the fixture is seeded on the superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::step_ops::{AddStepParams, DeleteStepParams};
use sqlx::PgPool;
use uuid::Uuid;

/// A server whose every connection is the application role.
/// The stdio viewer of `server`'s own agent: what a stdio `#[tool]` body
/// resolves (`request_viewer(self, None)`), and the principal `add_step` /
/// `delete_step` author as with no token (batch H-b).
async fn stdio_viewer(server: &EpiGraphMcpFull) -> epigraph_db::visibility::Viewer {
    epigraph_mcp::tools::viewer::request_viewer(server, None)
        .await
        .expect("the server agent's stdio viewer")
}

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

/// A level-`level` public claim owned by `owner`, with a step lineage.
async fn step_claim(pool: &PgPool, owner: Uuid, level: i32, content: &str) -> (Uuid, Uuid) {
    let id = Uuid::new_v4();
    let lineage = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels, properties, step_lineage_id) \
         VALUES ($1, $2, $3, 0.99, (SELECT id FROM agents ORDER BY created_at LIMIT 1), true, \
                 'public', $4, ARRAY['claim','workflow_step'], $5, $6)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(owner)
    .bind(serde_json::json!({"level": level, "kind": "workflow_step"}))
    .bind(lineage)
    .execute(pool)
    .await
    .expect("step claim");
    (id, lineage)
}

async fn edge(
    pool: &PgPool,
    source: Uuid,
    source_type: &str,
    target: Uuid,
    rel: &str,
    props: serde_json::Value,
) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES (gen_random_uuid(), $1, $2, $3, 'claim', $4, $5)",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(rel)
    .bind(props)
    .execute(pool)
    .await
    .expect("edge");
}

struct Legacy {
    id: Uuid,
    name: String,
    steps: Vec<(Uuid, Uuid)>,
}

/// Make `server`'s own agent a writer of `wf`'s owner group, so the stdio
/// lineage gate admits it through the owner-group arm (ownership P1: the
/// recorded submitter grants nothing). The legacy row is owned by a sentinel
/// group no session writes, so its first caller's personal group (which that
/// caller administers) takes the ROW over, and a later caller is seated there
/// as a writer. Only the `workflows` row moves: the phase, the steps and the
/// chain edges stay world-owned, and those are what these tests pin.
async fn submitted_by(pool: &PgPool, wf: &Legacy, server: &EpiGraphMcpFull) {
    let agent = server.server_agent_id().await.expect("the server's agent");
    let world = fixture::world_group(pool).await;
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM workflows WHERE id = $1")
        .bind(wf.id)
        .fetch_one(pool)
        .await
        .expect("the row's owner group");
    if owner == world || owner == Uuid::from_u128(0xdead) {
        let group = personal_group_of(pool, agent).await;
        sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
            .bind(wf.id)
            .bind(group)
            .execute(pool)
            .await
            .expect("give the row to the caller's group");
    } else {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer') \
             ON CONFLICT (group_id, agent_id, epoch) DO UPDATE SET revoked_at = NULL",
        )
        .bind(owner)
        .bind(agent)
        .execute(pool)
        .await
        .expect("seat the caller in the row's group");
    }
}

/// A LEGACY hierarchical workflow: its phase and its three steps are public
/// claims owned by the WORLD group (the shape pre-tenancy rows were
/// backfilled to), chained `s0 -> s1 -> s2` by world-owned `step_follows`
/// edges. No application session writes the world group, so none may delete
/// those edges (migration 120: owner or co-owner only; 115's source-writer arm
/// is gone).
async fn legacy_workflow(pool: &PgPool) -> Legacy {
    fixture::seed_agent_with_group(pool, "legacy-author").await;
    let world = fixture::world_group(pool).await;
    let name = format!("legacy-wf-{}", Uuid::new_v4());
    let wf = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata) \
         VALUES ($1, $2, 0, 'a legacy goal', '{}'::jsonb)",
    )
    .bind(wf)
    .bind(&name)
    .execute(pool)
    .await
    .expect("workflow");
    let (phase, _) = step_claim(pool, world, 1, &format!("{name} phase")).await;
    edge(
        pool,
        wf,
        "workflow",
        phase,
        "executes",
        serde_json::json!({"plan_index": 0}),
    )
    .await;
    let mut steps = Vec::new();
    for i in 0..3 {
        let s = step_claim(pool, world, 2, &format!("{name} step {i}")).await;
        edge(
            pool,
            wf,
            "workflow",
            s.0,
            "executes",
            serde_json::json!({"plan_index": i + 1}),
        )
        .await;
        edge(
            pool,
            phase,
            "claim",
            s.0,
            "decomposes_to",
            serde_json::json!({}),
        )
        .await;
        steps.push(s);
    }
    for w in steps.windows(2) {
        edge(
            pool,
            w[0].0,
            "claim",
            w[1].0,
            "step_follows",
            serde_json::json!({}),
        )
        .await;
    }
    let owners: Vec<Uuid> = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges WHERE relationship = 'step_follows' AND source_id = ANY($1)",
    )
    .bind(steps.iter().map(|s| s.0).collect::<Vec<_>>())
    .fetch_all(pool)
    .await
    .expect("chain owners");
    assert_eq!(
        owners,
        vec![world, world],
        "fixture shape: world-owned chain edges"
    );
    Legacy {
        id: wf,
        name,
        steps,
    }
}

/// Every in-force `step_follows` edge out of `source`.
async fn successors(pool: &PgPool, source: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'step_follows' \
           AND valid_to IS NULL ORDER BY target_id",
    )
    .bind(source)
    .fetch_all(pool)
    .await
    .expect("successors")
}

async fn step_count(pool: &PgPool, name: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE content LIKE $1 || '%' OR content = 'inserted mid-chain'",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// A mid-chain insert whose `prev -> next` edge the stamped session may not
/// delete is REFUSED, with nothing written: no fork, no orphan step claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mid_chain_add_step_never_forks_the_chain(pool: PgPool) {
    let wf = legacy_workflow(&pool).await;
    let server = app_role_server(&pool).await;
    submitted_by(&pool, &wf, &server).await;
    let (s0, s1) = (wf.steps[0].0, wf.steps[1].0);
    let before = step_count(&pool, &wf.name).await;

    let r = epigraph_mcp::tools::step_ops::add_step(
        &server,
        &stdio_viewer(&server).await,
        AddStepParams {
            canonical_name: wf.name.clone(),
            step_text: "inserted mid-chain".to_string(),
            position: Some(1),
        },
        None,
    )
    .await;

    assert_eq!(
        successors(&pool, s0).await,
        vec![s1],
        "s0 keeps exactly one successor, s1: the chain did not fork (result: {r:?})"
    );
    let e = r.expect_err("a rewire that cannot remove prev -> next is refused");
    assert!(
        e.message.contains("step_follows"),
        "the refusal names the chain edge: {e:?}"
    );
    assert_eq!(
        step_count(&pool, &wf.name).await,
        before,
        "nothing was written: no step claim left outside the chain"
    );
}

/// Appending (no DELETE) still works on the same legacy workflow, and a
/// mid-chain insert into a chain the system agent wrote itself (the ordinary
/// shape: `add_step` twice) rewires cleanly.
///
/// `plan_index` on the stdio tool: each append to this all-public plan is
/// indexed one past the plan's last edge (the phase and steps hold 0..=3).
/// An insert is never indexed: it would have to move `b`'s world-owned
/// `executes` edge up by one, which no application session may update, so the
/// new edge is left unindexed and the tool answers a null `plan_index` instead
/// of colliding with `b`'s index.
#[sqlx::test(migrations = "../../migrations")]
async fn add_step_appends_and_rewires_a_chain_the_system_agent_wrote(pool: PgPool) {
    let wf = legacy_workflow(&pool).await;
    let server = app_role_server(&pool).await;
    submitted_by(&pool, &wf, &server).await;
    let s2 = wf.steps[2].0;
    let add = |text: &'static str, position: Option<u32>| {
        let server = &server;
        let name = wf.name.clone();
        async move {
            first_text(
                &epigraph_mcp::tools::step_ops::add_step(
                    server,
                    &stdio_viewer(server).await,
                    AddStepParams {
                        canonical_name: name,
                        step_text: text.to_string(),
                        position,
                    },
                    None,
                )
                .await
                .unwrap_or_else(|e| panic!("add_step {text}: {e:?}")),
            )
        }
    };
    let added_a = add("appended a", None).await;
    let added_b = add("appended b", None).await;
    assert_eq!(added_a["plan_index"], serde_json::json!(4), "{added_a}");
    assert_eq!(added_b["plan_index"], serde_json::json!(5), "{added_b}");
    let a = parse_uuid_field(&added_a, "step_claim_id");
    let b = parse_uuid_field(&added_b, "step_claim_id");
    assert_eq!(successors(&pool, s2).await, vec![a]);
    assert_eq!(successors(&pool, a).await, vec![b]);
    // The a -> b link carries an edge-keyed BBA (seeded privileged), so the
    // rewire's DELETE withdraws an edge factor: migration 120's cleanup must
    // close the row's window and record the `edge_retract` deferral (the
    // definer admits only an edge out of force) before the DELETE, in the act.
    let ab: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'step_follows'",
    )
    .bind(a)
    .bind(b)
    .fetch_one(&pool)
    .await
    .expect("a -> b");
    let frame = epigraph_db::FrameRepository::create(
        &pool,
        "binary_truth",
        Some("w12b"),
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("frame")
    .id;
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::MassFunctionRepository::store_in_slot(
        &mut *conn,
        b,
        frame,
        None,
        epigraph_db::BbaSlot::Edge(ab),
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("test"),
        None,
        None,
        "unknown",
        None,
    )
    .await
    .expect("an edge-keyed BBA on the chain link");
    drop(conn);

    // Between a and b: both are the system agent's claims, so it may delete
    // a -> b and the insert lands.
    let added_mid = add("between a and b", Some(4)).await;
    assert_eq!(
        added_mid.get("plan_index"),
        Some(&serde_json::Value::Null),
        "b's world-owned executes edge cannot move, so the insert is unindexed: {added_mid}"
    );
    let mid = parse_uuid_field(&added_mid, "step_claim_id");
    let indices: Vec<Option<i64>> = sqlx::query_scalar(
        "SELECT (e.properties->>'plan_index')::bigint FROM edges e \
          WHERE e.source_type = 'workflow' AND e.relationship = 'executes' \
            AND e.target_id = ANY($1) ORDER BY array_position($1, e.target_id)",
    )
    .bind(vec![b, mid])
    .fetch_all(&pool)
    .await
    .expect("indices of b and mid");
    assert_eq!(indices, vec![Some(5), None], "b keeps 5; mid has none");
    assert_eq!(
        successors(&pool, a).await,
        vec![mid],
        "a -> mid, and a -> b is gone"
    );
    assert_eq!(successors(&pool, mid).await, vec![b]);
    let gone: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM edges WHERE id = $1)")
        .bind(ab)
        .fetch_one(&pool)
        .await
        .expect("a -> b row");
    assert!(gone, "the rewire deleted the a -> b row");
    let deferred: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'cascade.deferred' AND details->>'cause' = 'edge_retract' \
            AND details->'trigger'->>'subject_id' = $1::text",
    )
    .bind(ab)
    .fetch_one(&pool)
    .await
    .expect("deferrals");
    assert_eq!(
        deferred, 1,
        "the deleted link's edge-keyed BBA cleanup was deferred in the act"
    );
}

/// An append to a plan whose `executes` edges carry no integer `plan_index`
/// (written before the ordinal existed) has no numbering to extend: the new
/// edge is written unindexed and the tool answers a null `plan_index`, rather
/// than starting a numbering of its own that would put the step FIRST in plan
/// order, ahead of every unindexed item.
#[sqlx::test(migrations = "../../migrations")]
async fn an_append_to_a_plan_without_plan_index_is_left_unindexed(pool: PgPool) {
    let wf = legacy_workflow(&pool).await;
    let stripped = sqlx::query(
        "UPDATE edges SET properties = properties - 'plan_index' \
          WHERE source_type = 'workflow' AND relationship = 'executes' \
            AND source_id = (SELECT id FROM workflows WHERE canonical_name = $1)",
    )
    .bind(&wf.name)
    .execute(&pool)
    .await
    .expect("harness: strip the ordinals")
    .rows_affected();
    assert_eq!(stripped, 4, "fixture shape: the phase and three steps");
    let server = app_role_server(&pool).await;
    submitted_by(&pool, &wf, &server).await;

    let added = first_text(
        &epigraph_mcp::tools::step_ops::add_step(
            &server,
            &stdio_viewer(&server).await,
            AddStepParams {
                canonical_name: wf.name.clone(),
                step_text: "appended to an unindexed plan".to_string(),
                position: None,
            },
            None,
        )
        .await
        .expect("add_step"),
    );
    assert_eq!(
        added.get("plan_index"),
        Some(&serde_json::Value::Null),
        "{added}"
    );
    let a = parse_uuid_field(&added, "step_claim_id");
    let properties: serde_json::Value = sqlx::query_scalar(
        "SELECT properties FROM edges WHERE source_type = 'workflow' \
            AND relationship = 'executes' AND target_id = $1",
    )
    .bind(a)
    .fetch_one(&pool)
    .await
    .expect("the new executes edge");
    assert_eq!(properties, serde_json::json!({"level": 2}));
    assert_eq!(
        successors(&pool, wf.steps[2].0).await,
        vec![a],
        "calibration: the append landed at the end of the chain"
    );
}

/// `delete_step` retires the step's plan MEMBERSHIP, not the step claim: an
/// admin of the plan's owner group (ownership P1) retires the `executes` edge
/// of a world-owned step it may not write, and the claim keeps its truth value
/// and stays current. (It used to soft-delete the claim, and on a claim the
/// stamp could not write it changed nothing and reported success.)
#[sqlx::test(migrations = "../../migrations")]
async fn delete_step_retires_the_membership_and_leaves_a_world_owned_claim(pool: PgPool) {
    let wf = legacy_workflow(&pool).await;
    let server = app_role_server(&pool).await;
    submitted_by(&pool, &wf, &server).await;
    let (s1, lineage) = wf.steps[1];

    let r = epigraph_mcp::tools::step_ops::delete_step(
        &server,
        &stdio_viewer(&server).await,
        DeleteStepParams {
            canonical_name: wf.name.clone(),
            step_lineage_id: lineage.to_string(),
        },
        None,
    )
    .await
    .expect("an admin of the plan's owner group retires the membership");
    let retired = first_text(&r)["retired_edge_ids"]
        .as_array()
        .map_or(0, Vec::len);
    assert_eq!(retired, 1, "the step's one executes edge is retired: {r:?}");
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'executes' AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(wf.id)
    .bind(s1)
    .fetch_one(&pool)
    .await
    .expect("live executes edges");
    assert_eq!(live, 0, "the membership is retired");
    let (truth, current): (f64, bool) =
        sqlx::query_as("SELECT truth_value, is_current FROM claims WHERE id = $1")
            .bind(s1)
            .fetch_one(&pool)
            .await
            .expect("truth");
    assert!(
        (truth - 0.99).abs() < 1e-9 && current,
        "the world-owned step claim is untouched: truth {truth}, current {current}"
    );
}

/// A withdrawn `prev -> next` orders nothing, so it is not in the way of a
/// mid-chain insert either: a legacy chain whose only `s0 -> s1` link is
/// withdrawn (and world-owned, so no session may delete it) takes the step, and
/// the row stays as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawn_prev_to_next_is_not_in_the_way_of_the_insert(pool: PgPool) {
    insert_past(
        pool,
        "UPDATE edges SET valid_to = now() - interval '1 hour' \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'step_follows'",
        "valid_to < now()",
    )
    .await;
}

/// Nor is one that is not committed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_uncommitted_prev_to_next_is_not_in_the_way_of_the_insert(pool: PgPool) {
    insert_past(
        pool,
        "WITH gone AS (DELETE FROM edges WHERE source_id = $1 AND target_id = $2 \
                          AND relationship = 'step_follows' RETURNING 1) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         SELECT $1, 'claim', $2, 'claim', 'step_follows', 'candidate' FROM gone",
        "candidate_state = 'candidate'",
    )
    .await;
}

/// `change` makes the legacy chain's one `s0 -> s1` link ($1, $2) a row that
/// orders nothing (`left` selects it): the insert between them goes through and
/// leaves that row.
async fn insert_past(pool: PgPool, change: &str, left: &str) {
    let wf = legacy_workflow(&pool).await;
    let (s0, s1, s2) = (wf.steps[0].0, wf.steps[1].0, wf.steps[2].0);
    let changed = sqlx::query(change)
        .bind(s0)
        .bind(s1)
        .execute(&pool)
        .await
        .expect("change s0 -> s1 (privileged)")
        .rows_affected();
    assert_eq!(changed, 1, "fixture shape");
    let workflow_id: Uuid =
        sqlx::query_scalar("SELECT id FROM workflows WHERE canonical_name = $1")
            .bind(&wf.name)
            .fetch_one(&pool)
            .await
            .expect("workflow id");
    let order = || async {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, workflow_id)
            .await
            .expect("ordered_steps")
    };
    assert_eq!(
        order().await,
        vec![s0, s1, s2],
        "calibration: the plan's own order, without that link"
    );
    let before = step_count(&pool, &wf.name).await;
    let server = app_role_server(&pool).await;
    submitted_by(&pool, &wf, &server).await;

    epigraph_mcp::tools::step_ops::add_step(
        &server,
        &stdio_viewer(&server).await,
        AddStepParams {
            canonical_name: wf.name.clone(),
            step_text: "inserted mid-chain".to_string(),
            position: Some(1),
        },
        None,
    )
    .await
    .expect("the insert");
    assert_eq!(step_count(&pool, &wf.name).await, before + 1);
    let after = order().await;
    assert_eq!(after.len(), 4, "{after:?}");
    assert_eq!([after[0], after[2], after[3]], [s0, s1, s2], "{after:?}");
    let kept: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'step_follows' AND {left}"
    ))
    .bind(s0)
    .bind(s1)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(kept, 1, "the row is left");
}

/// Operator default W12-OD2, revised when workflow writes moved to the
/// caller: `add_step` writes AS ITS CALLER. A chain edge a caller writes between
/// two step claims (`step_follows`, `decomposes_to`) is owned by the group that
/// owns its SOURCE claim (migration 482), and by THAT caller's writer group
/// where the world owns the source, as it does this legacy row's own claims
/// (migration 120); the public plan's
/// `executes` edge (workflow -> claim) onto its public step is owned by the
/// plan's own group whoever writes it (migration 413, its source end), which
/// for this legacy row is the world; `AUTHORED` (agent -> claim) stays outside
/// both rules, so world-owned. (Before, every caller wrote under the one shared
/// `workflow-ingest-system` principal, so its group owned every caller's chain
/// edges.) The author record is the caller either way. The caller's AUTHORITY over the workflow is the app-layer check
/// (`tools::workflow_authority`); this pins the database half only.
#[sqlx::test(migrations = "../../migrations")]
async fn two_callers_chain_edges_are_owned_by_their_source_steps_group(pool: PgPool) {
    let wf = legacy_workflow(&pool).await;
    let s2 = wf.steps[2].0;
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let first = build_scoped_test_server(plain.clone(), scoped.clone());
    // A second DECLARED signer: a server with none is refused every workflow
    // mutation on stdio (backlog a37edb42).
    let second = {
        let signer = epigraph_crypto::AgentSigner::from_bytes(&[0xB3u8; 32]).expect("signer");
        let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
            .with_scoped_pool(scoped.clone());
        EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
    };
    let first_agent = first.server_agent_id().await.expect("agent");
    let second_agent = second.server_agent_id().await.expect("agent");
    assert_ne!(first_agent, second_agent, "two different callers");
    // Each caller is admitted as the row's submitter when it writes (the
    // record is moved between them). The chain edges below are the point.
    submitted_by(&pool, &wf, &first).await;

    async fn add(server: &EpiGraphMcpFull, name: &str, text: &str, position: Option<u32>) -> Uuid {
        let r = epigraph_mcp::tools::step_ops::add_step(
            server,
            &stdio_viewer(server).await,
            AddStepParams {
                canonical_name: name.to_string(),
                step_text: text.to_string(),
                position,
            },
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add_step {text}: {e:?}"));
        parse_uuid_field(&first_text(&r), "step_claim_id")
    }
    let a = add(&first, &wf.name, "by the first caller", None).await;
    submitted_by(&pool, &wf, &second).await;
    let b = add(&second, &wf.name, "by the second caller", None).await;

    let first_group = personal_group_of(&pool, first_agent).await;
    let second_group = personal_group_of(&pool, second_agent).await;
    let world = fixture::world_group(&pool).await;
    // 413: `executes` is the plan's: its own group, or the world when the
    // plan's group is the world (this legacy row's).
    let plan_owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM workflows WHERE id = $1")
        .bind(wf.id)
        .fetch_one(&pool)
        .await
        .expect("the plan's owner group");
    let plan_edge_owner = if plan_owner == world || plan_owner == Uuid::from_u128(0xdead) {
        world
    } else {
        plan_owner
    };
    for (step, author, group) in [
        (a, first_agent, first_group),
        (b, second_agent, second_group),
    ] {
        let claim_author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
            .bind(step)
            .fetch_one(&pool)
            .await
            .expect("the step's author");
        assert_eq!(claim_author, author, "the step is its caller's own");
        let owners: Vec<(String, Uuid, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
            "SELECT e.relationship, e.owner_group_id, e.writer_group_id, \
                    (SELECT c.owner_group_id FROM claims c WHERE c.id = e.source_id) \
               FROM edges e WHERE e.target_id = $1 ORDER BY e.relationship",
        )
        .bind(step)
        .fetch_all(&pool)
        .await
        .expect("the new edges");
        assert!(!owners.is_empty());
        for (rel, owner, writer, source_owner) in &owners {
            assert_eq!(
                *writer,
                Some(group),
                "{rel}: the author record is the writing caller's own group"
            );
            // `AUTHORED` (an agent endpoint) is outside both rules, so the
            // trigger owns it by the world; `executes` follows its source end,
            // the plan (migration 413), whichever caller wrote it.
            let want = match rel.as_str() {
                "AUTHORED" => world,
                "executes" => plan_edge_owner,
                _ => source_owner.filter(|g| *g != world).unwrap_or(group),
            };
            assert_eq!(*owner, want, "{rel}: {owners:?}");
        }
        // The second caller's step follows the first's, a claim of the plan's
        // group: the link is that group's, not its writer's.
        if step == b {
            assert!(
                owners
                    .iter()
                    .any(|(rel, owner, ..)| rel == "step_follows" && *owner == plan_owner),
                "{owners:?}"
            );
            assert_ne!(plan_owner, group, "PREMISE: two different groups");
        }
    }
    assert_eq!(successors(&pool, s2).await, vec![a]);

    // `a -> b` was written by the SECOND caller (it appended b), so the second
    // caller removes it to insert between them.
    let mid = add(&second, &wf.name, "between the two callers", Some(4)).await;
    assert_eq!(
        successors(&pool, a).await,
        vec![mid],
        "a -> mid, a -> b gone"
    );
    assert_eq!(successors(&pool, mid).await, vec![b]);
}

/// Two deletes of ADJACENT steps at once leave one chain (backlog 6da423e7).
/// The first has retired `s1` and not committed when the tool call that
/// deletes `s2` arrives: that call waits for it, so it reads the chain without
/// `s1` and links `s0` to the appended step. Without the lock it read `s1` as
/// `s2`'s neighbour, wrote `s1 -> s3`, and nothing linked `s0` to `s3`.
#[sqlx::test(migrations = "../../migrations")]
async fn two_concurrent_deletes_of_adjacent_steps_leave_one_chain(pool: PgPool) {
    let wf = legacy_workflow(&pool).await;
    let server = app_role_server(&pool).await;
    submitted_by(&pool, &wf, &server).await;
    let viewer = stdio_viewer(&server).await;
    let added = first_text(
        &epigraph_mcp::tools::step_ops::add_step(
            &server,
            &viewer,
            AddStepParams {
                canonical_name: wf.name.clone(),
                step_text: "the fourth step".to_string(),
                position: None,
            },
            None,
        )
        .await
        .expect("add_step"),
    );
    let s3 = parse_uuid_field(&added, "step_claim_id");
    let s0 = wf.steps[0].0;

    let mut first = pool.begin().await.expect("first transaction");
    epigraph_ingest_executor::delete_step(&mut first, None, &wf.name, wf.steps[1].1)
        .await
        .expect("delete s1");

    let done = std::sync::atomic::AtomicBool::new(false);
    let second = async {
        let r = epigraph_mcp::tools::step_ops::delete_step(
            &server,
            &viewer,
            DeleteStepParams {
                canonical_name: wf.name.clone(),
                step_lineage_id: wf.steps[2].1.to_string(),
            },
            None,
        )
        .await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        r
    };
    // Commits the first once the second waits on a lock, or has finished.
    let commit = async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut waited = false;
        while !waited
            && !done.load(std::sync::atomic::Ordering::SeqCst)
            && std::time::Instant::now() < deadline
        {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&pool)
            .await
            .expect("pg_stat_activity");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        first.commit().await.expect("commit the first delete");
        waited
    };
    let (r, waited) = tokio::join!(second, commit);
    r.expect("delete s2");

    let mut conn = pool.acquire().await.expect("conn");
    let order = epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, wf.id)
        .await
        .expect("order");
    assert_eq!(order, vec![s0, s3], "both steps left the plan");
    assert!(
        successors(&pool, s0).await.contains(&s3),
        "the chain split: nothing links the first remaining step to the last"
    );
    assert!(waited, "the second delete did not wait for the first");
}

/// Whether a backend of this test's database waits for a lock while it runs a
/// statement that contains `statement`, polled until one does or `done` is set
/// (deadline 30 s).
async fn waits_in(pool: &PgPool, statement: &str, done: &std::sync::atomic::AtomicBool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND strpos(query, $1) > 0)",
        )
        .bind(statement)
        .fetch_one(pool)
        .await
        .expect("pg_stat_activity");
        if waiting {
            return true;
        }
        if done.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// The statement `WorkflowRepository::lock_for_plan_edit` runs.
const PLAN_LOCK: &str = "epigraph_workflow_lock_readable";

/// [`legacy_workflow`] with a fourth step `server`'s agent added, so its agent
/// may evolve that one. Returns the workflow and the fourth step's claim.
async fn plan_with_own_last_step(pool: &PgPool, server: &EpiGraphMcpFull) -> (Legacy, Uuid) {
    let wf = legacy_workflow(pool).await;
    submitted_by(pool, &wf, server).await;
    let added = first_text(
        &epigraph_mcp::tools::step_ops::add_step(
            server,
            &stdio_viewer(server).await,
            AddStepParams {
                canonical_name: wf.name.clone(),
                step_text: "the fourth step".to_string(),
                position: None,
            },
            None,
        )
        .await
        .expect("add_step"),
    );
    let last = parse_uuid_field(&added, "step_claim_id");
    (wf, last)
}

async fn evolve(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    parent: Uuid,
) -> Result<Uuid, rmcp::model::ErrorData> {
    epigraph_mcp::tools::evolve_step::evolve_step(
        server,
        viewer,
        serde_json::from_value(serde_json::json!({
            "parent_id": parent.to_string(),
            "content": "the fourth step, revised",
            "edge_type": "supersedes",
        }))
        .expect("EvolveStepParams"),
        None,
    )
    .await
    .map(|r| parse_uuid_field(&first_text(&r), "claim_id"))
}

/// The plan after `s2` was deleted and `last` evolved: `s2` is out, `s1` links
/// to the last slot, and `last` was superseded.
async fn assert_both_landed(pool: &PgPool, wf: &Legacy, last: Uuid, head: Uuid) {
    let mut conn = pool.acquire().await.expect("conn");
    let order = epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, wf.id)
        .await
        .expect("order");
    assert_eq!(order.len(), 3, "one step left the plan: {order:?}");
    assert_eq!(order[..2], [wf.steps[0].0, wf.steps[1].0]);
    assert!(order[2] == last || order[2] == head, "{order:?}");
    assert!(
        successors(pool, wf.steps[1].0).await.contains(&order[2]),
        "the chain split: nothing links the second step to the last"
    );
    let current: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims WHERE is_current AND step_lineage_id = \
           (SELECT step_lineage_id FROM claims WHERE id = $1)",
    )
    .bind(last)
    .fetch_all(pool)
    .await
    .expect("lineage heads");
    assert_eq!(current, vec![head], "the evolve's claim is the one head");
}

/// `evolve_step` takes the plan lock `delete_step` takes, delete first: the
/// delete has not committed when the evolve arrives, so the evolve waits on
/// the plan, and both land.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evolve_waits_for_a_delete_in_the_same_plan(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (wf, last) = plan_with_own_last_step(&pool, &server).await;
    let viewer = stdio_viewer(&server).await;

    let mut delete = pool.begin().await.expect("the delete's transaction");
    epigraph_ingest_executor::delete_step(&mut delete, None, &wf.name, wf.steps[2].1)
        .await
        .expect("delete s2");

    let done = std::sync::atomic::AtomicBool::new(false);
    let evolved = async {
        let r = evolve(&server, &viewer, last).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        r
    };
    let commit = async {
        let waited = waits_in(&pool, PLAN_LOCK, &done).await;
        // It waits there before it takes the step: an evolve that took the
        // plan only after the step would hold this row here. (The delete's own
        // link to the step holds it `FOR KEY SHARE`, which this mode passes.)
        let step_free: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE SKIP LOCKED")
                .bind(last)
                .fetch_optional(&pool)
                .await
                .expect("probe the parent's row");
        delete.commit().await.expect("commit the delete");
        (waited, step_free.is_some())
    };
    let (head, (waited, step_free)) = tokio::join!(evolved, commit);
    let head = head.expect("evolve the last step");
    assert!(waited, "the evolve did not wait on the plan");
    assert!(step_free, "the evolve locked the step before the plan");
    assert_both_landed(&pool, &wf, last, head).await;
}

/// The other order: the evolve holds the plan and has not committed (it is
/// stopped at the parent's row, which a third connection holds) when the
/// delete arrives, so the delete waits on the plan, and both land. An evolve
/// that locked the step before the plan would hold neither here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_delete_waits_for_an_evolve_in_the_same_plan(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (wf, last) = plan_with_own_last_step(&pool, &server).await;
    let viewer = stdio_viewer(&server).await;

    let mut hold = pool.begin().await.expect("the holder's transaction");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(last)
        .execute(&mut *hold)
        .await
        .expect("hold the parent's row");

    let evolve_done = std::sync::atomic::AtomicBool::new(false);
    let delete_done = std::sync::atomic::AtomicBool::new(false);
    let evolved = async {
        let r = evolve(&server, &viewer, last).await;
        evolve_done.store(true, std::sync::atomic::Ordering::SeqCst);
        r
    };
    let deleted = async {
        let stopped = waits_in(&pool, "COALESCE(c.step_lineage_id, c.id)", &evolve_done).await;
        let r = epigraph_mcp::tools::step_ops::delete_step(
            &server,
            &viewer,
            DeleteStepParams {
                canonical_name: wf.name.clone(),
                step_lineage_id: wf.steps[2].1.to_string(),
            },
            None,
        )
        .await;
        delete_done.store(true, std::sync::atomic::Ordering::SeqCst);
        (stopped, r)
    };
    let release = async {
        let waited = waits_in(&pool, PLAN_LOCK, &delete_done).await;
        hold.commit().await.expect("release the parent's row");
        waited
    };
    let (head, (stopped, deleted), waited) = tokio::join!(evolved, deleted, release);
    let head = head.expect("evolve the last step");
    deleted.expect("delete s2");
    assert!(stopped, "the evolve never reached the parent's row");
    assert!(waited, "the delete did not wait on the plan");
    assert_both_landed(&pool, &wf, last, head).await;
}

/// Wait until the call that sets `done` waits (in `statement`) for the row
/// `other` holds ([`holding`]), then ask on `other` for the plan that call
/// already holds. PostgreSQL ends the call: `other` never looks for a
/// deadlock.
async fn close_a_cycle(
    pool: &PgPool,
    mut other: sqlx::Transaction<'static, sqlx::Postgres>,
    statement: &str,
    plan: Uuid,
    done: &std::sync::atomic::AtomicBool,
) {
    assert!(
        waits_in(pool, statement, done).await,
        "the call never reached the held row"
    );
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
        .bind(plan)
        .execute(&mut *other)
        .await
        .expect("the other transaction gets the plan when the call gives way");
    other.rollback().await.expect("rollback");
}

/// A transaction that holds `table`'s row `held` and never looks for a
/// deadlock.
async fn holding(
    pool: &PgPool,
    table: &str,
    held: Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut other = pool.begin().await.expect("the other transaction");
    sqlx::query("SET LOCAL deadlock_timeout = '120s'")
        .execute(&mut *other)
        .await
        .expect("deadlock_timeout");
    sqlx::query(&format!("SELECT 1 FROM {table} WHERE id = $1 FOR UPDATE"))
        .bind(held)
        .execute(&mut *other)
        .await
        .expect("hold the row");
    other
}

/// `evolve_step` and `delete_step` answer a call PostgreSQL ended as a
/// deadlock with a coded, retryable refusal that names no row, and the same
/// call then succeeds. The REST twin answers 409
/// (`evolve_step_lineage_authority.rs`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_write_ended_by_a_deadlock_answers_a_retryable_refusal(pool: PgPool) {
    // The server's sessions look for a deadlock only after 5 s of waiting, so
    // the cycle is closed before they do and the call is the one ended.
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .expect("current_database");
    sqlx::query(&format!(
        "ALTER DATABASE \"{db}\" SET deadlock_timeout = '5s'"
    ))
    .execute(&pool)
    .await
    .expect("set deadlock_timeout");
    let server = app_role_server(&pool).await;
    let (wf, last) = plan_with_own_last_step(&pool, &server).await;
    let viewer = stdio_viewer(&server).await;
    let retryable = |e: rmcp::model::ErrorData| {
        assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{e:?}");
        assert_eq!(e.message, epigraph_db::DEADLOCK_RETRY);
        assert_eq!(
            e.data,
            Some(serde_json::json!({
                "error": "deadlock", "kind": "conflict", "retryable": true,
            }))
        );
    };

    let done = std::sync::atomic::AtomicBool::new(false);
    let other = holding(&pool, "claims", last).await;
    let call = async {
        let r = evolve(&server, &viewer, last).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        r
    };
    let (r, ()) = tokio::join!(
        call,
        close_a_cycle(
            &pool,
            other,
            "COALESCE(c.step_lineage_id, c.id)",
            wf.id,
            &done
        )
    );
    retryable(r.expect_err("the evolve gave way"));
    let head = evolve(&server, &viewer, last).await.expect("the retry");

    let delete = || {
        epigraph_mcp::tools::step_ops::delete_step(
            &server,
            &viewer,
            DeleteStepParams {
                canonical_name: wf.name.clone(),
                step_lineage_id: wf.steps[2].1.to_string(),
            },
            None,
        )
    };
    let executes: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'executes'",
    )
    .bind(wf.id)
    .bind(wf.steps[2].0)
    .fetch_one(&pool)
    .await
    .expect("the step's executes edge");
    let done = std::sync::atomic::AtomicBool::new(false);
    let other = holding(&pool, "edges", executes).await;
    let call = async {
        let r = delete().await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        r
    };
    let (r, ()) = tokio::join!(
        call,
        close_a_cycle(&pool, other, "epigraph_retire_plan_members", wf.id, &done)
    );
    retryable(r.expect_err("the delete gave way"));
    delete().await.expect("the retry");
    assert_both_landed(&pool, &wf, last, head).await;
}
