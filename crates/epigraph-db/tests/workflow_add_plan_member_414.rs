//! Migration 414's plan membership definer, `epigraph_add_plan_member`
//! (backlog 0239f852; re-bodied by 435 to the owner group's writers and the
//! audited `claims:admin` act, backlog ee290133), called the way
//! `add_step` calls it (`EdgeRepository::create_plan_member_by_definer_signed_conn`)
//! on an APPLICATION-ROLE transaction stamped from each principal, so the
//! database's own authority check is what is measured, not the Rust gate in
//! front of it:
//!
//! * `the_414_definer_admits_each_live_workflow_authority_arm_and_stamps_the_plan_group`
//! * `the_414_definer_refuses_every_caller_without_live_workflow_authority`
//!   (since 435 the plan's submitter, its operator and their delegates too)
//! * `the_414_definer_refuses_what_is_not_a_public_plan_heads_membership`
//! * `the_414_definer_writes_a_membership_once`
//! * `the_414_definer_refills_a_planless_older_generation_once`

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/delegation_fixture.rs"]
mod delegation;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::{EdgeSignatureRepository, EdgeSigningKey, PlanMemberAdminAct};
use epigraph_db::{EdgeRepository, ScopedPool, SessionGucMode, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

/// A public `workflows` row `canonical`/`generation` in `group`, recording
/// `submitter` (none when `None`).
async fn plan(
    pool: &PgPool,
    canonical: &str,
    generation: i32,
    visibility: &str,
    group: Uuid,
    submitter: Option<Uuid>,
) -> Uuid {
    let id = Uuid::new_v4();
    let metadata = match submitter {
        Some(s) => serde_json::json!({ "epigraph_submitted_by": s.to_string() }),
        None => serde_json::json!({}),
    };
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(canonical)
    .bind(generation)
    .bind(format!("{canonical} goal"))
    .bind(metadata)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a workflows row");
    id
}

/// The application-role `ScopedPool` the request DSN is.
async fn app_scoped(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

/// `add_step`'s membership write through the definer, on a transaction of
/// `scoped` stamped from `principal`, committed on success. `Err((sqlstate,
/// message))` on a refusal (rolled back).
#[allow(clippy::too_many_arguments)]
async fn add_member_as(
    pool: &PgPool,
    scoped: &ScopedPool,
    principal: Uuid,
    key: EdgeSigningKey<'_>,
    workflow: Uuid,
    step: Uuid,
    properties: serde_json::Value,
    admin: Option<PlanMemberAdminAct>,
) -> Result<(Uuid, bool), (String, String)> {
    let viewer = Viewer::resolve(pool, principal).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    let r = EdgeRepository::create_plan_member_by_definer_signed_conn(
        &mut tx,
        Some(key),
        workflow,
        step,
        properties,
        admin,
    )
    .await;
    match r {
        Ok((row, created)) => {
            tx.commit().await.expect("commit");
            Ok((row.id, created))
        }
        Err(epigraph_db::DbError::QueryFailed { source }) => {
            let d = source.as_database_error().expect("a database error");
            Err((
                d.code().map(|c| c.to_string()).unwrap_or_default(),
                d.message().to_string(),
            ))
        }
        // Registered for 22023 alone, so it carries its message only.
        Err(e) if e.is_plan_shape_refusal() => Err(("22023".into(), e.to_string())),
        Err(e) => panic!("an unexpected error: {e}"),
    }
}

/// `(visibility, owner group, signer)` of every `executes` edge of `workflow`.
async fn members(pool: &PgPool, workflow: Uuid) -> Vec<(String, Uuid, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, signer_id FROM edges \
          WHERE source_id = $1 AND relationship = 'executes' ORDER BY created_at, id",
    )
    .bind(workflow)
    .fetch_all(pool)
    .await
    .expect("members")
}

/// The `workflows.plan_member_write` audit rows about `edge`: `(arm,
/// acting_agent, acted_for)`.
async fn audit(pool: &PgPool, edge: Uuid) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as(
        "SELECT details->>'arm', details->>'acting_agent', details->>'acted_for' \
           FROM security_events \
          WHERE event_type = 'workflows.plan_member_write' AND details->>'edge_id' = $1::text",
    )
    .bind(edge)
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

/// A signer agent whose registered key verifies the edges it attests.
async fn signer_agent(pool: &PgPool, signer: &AgentSigner) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, "m414-signer").await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(agent)
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the signer's key");
    agent
}

/// An oauth client of `agent` granting `scopes`.
async fn client(pool: &PgPool, agent: Uuid, scopes: &[&str]) -> Uuid {
    let id = Uuid::new_v4();
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'm414 client', 'human', $3, $3, 'active', $4)",
    )
    .bind(id)
    .bind(format!("m414-{id}"))
    .bind(&scopes)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the client record");
    id
}

/// The world every test reads:
///
/// * `m` administers team group `g`; `w` is a writer of `g`. Nobody else
///   writes `g`.
/// * `s` (an agent) is linked to the human `o`; `s` SUBMITTED `wf`, a public
///   plan in `g`. `o` is the submitter's OPERATOR.
/// * `d` is live-linked to `o` (a DELEGATE of the submitter's operator).
/// * `h` (a human) SUBMITTED `hwf`, a public plan in `g`; `dh` is live-linked
///   to `h` (a DELEGATE of the submitter).
/// * Outsiders: `n` (no link), `e` (live-linked to another human `q`), `q`,
///   `r` (linked to `o`, link retired).
/// * `z`, a human holding an active `claims:admin` client `z_client`, and an
///   ungranted one, `z_bare`.
struct World {
    g: Uuid,
    s: Uuid,
    o: Uuid,
    d: Uuid,
    h: Uuid,
    dh: Uuid,
    w: Uuid,
    n: Uuid,
    e: Uuid,
    q: Uuid,
    r: Uuid,
    z: Uuid,
    z_client: Uuid,
    z_bare: Uuid,
    wf: Uuid,
    hwf: Uuid,
    author: Uuid,
}

async fn world(pool: &PgPool) -> World {
    fixture::grant_app_privileges(pool, "epigraph_app").await;
    let (m, _) = fixture::seed_human_operator(pool, "m414-team-admin").await;
    let g = fixture::verb_team_group(pool, "m414-team", m).await;
    let (w, _) = fixture::seed_human_operator(pool, "m414-team-writer").await;
    fixture::verb_team_group_add(pool, g, w, "writer").await;
    let (o, _) = delegation::human_operator(pool, "m414-operator").await;
    let s = delegation::linked_principal(pool, o, "m414-submitter").await;
    let d = delegation::linked_principal(pool, o, "m414-delegate").await;
    let (h, _) = delegation::human_operator(pool, "m414-human-submitter").await;
    let dh = delegation::linked_principal(pool, h, "m414-human-delegate").await;
    let (n, _) = fixture::seed_agent_with_group(pool, "m414-outsider").await;
    let (q, _) = delegation::human_operator(pool, "m414-other-human").await;
    let e = delegation::linked_principal(pool, q, "m414-other-delegate").await;
    let r = delegation::linked_principal(pool, o, "m414-retired").await;
    delegation::retire_link(pool, r).await;
    let (z, _) = fixture::seed_human_operator(pool, "m414-admin").await;
    let z_client = client(pool, z, &["claims:admin"]).await;
    let z_bare = client(pool, z, &["claims:write"]).await;
    let wf = plan(pool, "m414-plan", 0, "public", g, Some(s)).await;
    let hwf = plan(pool, "m414-human-plan", 0, "public", g, Some(h)).await;
    let (author, _) = fixture::seed_agent_with_group(pool, "m414-step-author").await;
    World {
        g,
        s,
        o,
        d,
        h,
        dh,
        w,
        n,
        e,
        q,
        r,
        z,
        z_client,
        z_bare,
        wf,
        hwf,
        author,
    }
}

/// `(arm, principal, workflow, admin act, the principal the arm acted for)`.
type ArmCase = (
    &'static str,
    Uuid,
    Uuid,
    Option<PlanMemberAdminAct>,
    Option<Uuid>,
);

fn admin_act(client_id: Uuid) -> Option<PlanMemberAdminAct> {
    Some(PlanMemberAdminAct {
        client_id,
        token_jti: Uuid::new_v4(),
    })
}

/// Every arm of the workflow gate, re-checked by the database, admits; the
/// edge is PUBLIC, owned by the PLAN's group (never the caller's), attested by
/// the key passed (a verifying v1 signature over a row that recomputes), and
/// one audit row names the arm and the principal it acted for.
#[sqlx::test(migrations = "../../migrations")]
async fn the_414_definer_admits_each_live_workflow_authority_arm_and_stamps_the_plan_group(
    pool: PgPool,
) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;
    let signer = AgentSigner::from_bytes(&[0x41; 32]).expect("signer");
    let signer_id = signer_agent(&pool, &signer).await;
    let key = EdgeSigningKey {
        signer: &signer,
        signer_id,
    };
    // Since 435 the two arms left: the plan's owner group's writer, and the
    // audited claims:admin act (the identity arms are refused below).
    let cases: [ArmCase; 2] = [
        ("owner_group_writer", w.w, w.wf, None, None),
        ("admin", w.z, w.wf, admin_act(w.z_client), None),
    ];
    let public_viewer = fixture::public_viewer(&pool).await;
    for (i, (arm, principal, wf, admin, acted_for)) in cases.into_iter().enumerate() {
        let step =
            fixture::seed_public_claim(&pool, w.author, &format!("m414 step {i} by {arm}")).await;
        let (edge, created) = add_member_as(
            &pool,
            &scoped,
            principal,
            key,
            wf,
            step,
            serde_json::json!({"level": 2, "plan_index": i}),
            admin,
        )
        .await
        .unwrap_or_else(|e| panic!("{arm} ({principal}) is admitted: {e:?}"));
        assert!(created, "{arm}: the edge was written");
        let stored: (String, Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT visibility::text, owner_group_id, signer_id FROM edges WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("the stored edge");
        assert_eq!(
            stored,
            ("public".to_string(), w.g, Some(signer_id)),
            "{arm}: public, owned by the plan's group, signed by the key passed"
        );
        let mut conn = pool.acquire().await.expect("acquire");
        let check = EdgeSignatureRepository::verify_conn(&mut conn, &public_viewer, edge)
            .await
            .expect("verify")
            .expect("the edge is readable");
        assert!(
            check.signature_valid && check.content_matches == Some(true),
            "{arm}: a verifying v1 attestation over the stored row: {check:?}"
        );
        assert_eq!(
            audit(&pool, edge).await,
            vec![(
                arm.to_string(),
                principal.to_string(),
                acted_for.map(|a| a.to_string())
            )],
            "{arm}: one audit row naming the arm"
        );
    }
}

/// A caller with no live workflow authority over the plan is refused WFO07
/// (42501) by the DATABASE, with nothing written: since 435 the plan's
/// recorded submitter, the submitter's operator and a delegate of either
/// (none of them writes the plan's group), an agent with no link, a
/// delegate of another human, that human, an agent whose link to the
/// submitter's operator is retired, an admin whose client record grants no
/// `claims:admin`, and an admin with a granted client that does not pass it
/// (the arm is the audited act, never the principal alone).
#[sqlx::test(migrations = "../../migrations")]
async fn the_414_definer_refuses_every_caller_without_live_workflow_authority(pool: PgPool) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;
    let signer = AgentSigner::from_bytes(&[0x42; 32]).expect("signer");
    let signer_id = signer_agent(&pool, &signer).await;
    let key = EdgeSigningKey {
        signer: &signer,
        signer_id,
    };
    let step = fixture::seed_public_claim(&pool, w.author, "m414 refused step").await;
    let audit_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'workflows.plan_member_write'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit count");
    for (label, principal, wf, admin) in [
        ("the recorded submitter", w.s, w.wf, None),
        ("the submitter's operator", w.o, w.wf, None),
        ("a delegate of the submitter's operator", w.d, w.wf, None),
        ("a human submitter", w.h, w.hwf, None),
        ("a delegate of a human submitter", w.dh, w.hwf, None),
        ("no link", w.n, w.wf, None),
        ("another human's delegate", w.e, w.wf, None),
        ("another human", w.q, w.wf, None),
        ("a retired link to the operator", w.r, w.wf, None),
        ("an ungranted admin client", w.z, w.wf, admin_act(w.z_bare)),
        ("an admin passing no client", w.z, w.wf, None),
        (
            "another principal's admin client",
            w.n,
            w.wf,
            admin_act(w.z_client),
        ),
    ] {
        let refused = add_member_as(
            &pool,
            &scoped,
            principal,
            key,
            wf,
            step,
            serde_json::json!({"level": 2}),
            admin,
        )
        .await;
        let (code, message) = refused.expect_err(label);
        assert_eq!(code, "42501", "{label}: {message}");
        assert!(message.starts_with("WFO07:"), "{label}: {message}");
        assert!(
            members(&pool, wf).await.is_empty(),
            "{label}: nothing written"
        );
    }
    let audit_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'workflows.plan_member_write'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit count");
    assert_eq!(audit_after, audit_before, "a refusal records nothing");
    // PREMISE: the owner group's writer is admitted on the same plan and
    // step, so each refusal above is the caller's, not the plan's.
    add_member_as(
        &pool,
        &scoped,
        w.w,
        key,
        w.wf,
        step,
        serde_json::json!({"level": 2}),
        None,
    )
    .await
    .expect("the owner group's writer is admitted");
}

/// An admitted caller (the owner group's writer) is refused WFO08 (22023), with nothing
/// written, for anything but a public plan head's membership of a public
/// claim in a real group: a group-private plan, an older generation, a
/// private step, and a property key other than `level` / `plan_index`. A
/// world-owned plan is refused earlier, by the authority check (WFO07).
#[sqlx::test(migrations = "../../migrations")]
async fn the_414_definer_refuses_what_is_not_a_public_plan_heads_membership(pool: PgPool) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;
    let signer = AgentSigner::from_bytes(&[0x43; 32]).expect("signer");
    let signer_id = signer_agent(&pool, &signer).await;
    let key = EdgeSigningKey {
        signer: &signer,
        signer_id,
    };
    let world_group = fixture::world_group(&pool).await;
    let private_plan = plan(&pool, "m414-private", 0, "group", w.g, Some(w.s)).await;
    let old_plan = plan(&pool, "m414-lineage", 0, "public", w.g, Some(w.s)).await;
    plan(&pool, "m414-lineage", 1, "public", w.g, Some(w.s)).await;
    // The older generation HAS a plan (a non-head row is admitted only while
    // it has none: `the_414_definer_refills_a_planless_older_generation_once`).
    let old_step = fixture::seed_public_claim(&pool, w.author, "m414 old plan step").await;
    harness_executes(&pool, old_plan, old_step).await;
    let world_plan = plan(&pool, "m414-world", 0, "public", world_group, Some(w.s)).await;
    let step = fixture::seed_public_claim(&pool, w.author, "m414 shape step").await;
    // Private to a group the caller reads (the plan's own), so the refusal
    // is the definer's, not a hidden row's.
    let private_step = fixture::seed_group_claim(&pool, w.author, w.g, "m414 private step").await;
    for (label, wf, target, props) in [
        (
            "a group-private plan",
            private_plan,
            step,
            serde_json::json!({"level": 2}),
        ),
        (
            "an older generation",
            old_plan,
            step,
            serde_json::json!({"level": 2}),
        ),
        (
            "a private step",
            w.wf,
            private_step,
            serde_json::json!({"level": 2}),
        ),
        (
            "a foreign property key",
            w.wf,
            step,
            serde_json::json!({"level": 2, "owner": "me"}),
        ),
    ] {
        let before = members(&pool, wf).await;
        let refused = add_member_as(&pool, &scoped, w.w, key, wf, target, props, None).await;
        let (code, message) = refused.expect_err(label);
        assert_eq!(code, "22023", "{label}: {message}");
        assert!(message.starts_with("WFO08:"), "{label}: {message}");
        assert_eq!(members(&pool, wf).await, before, "{label}: nothing written");
    }
    // A world-owned plan has an owner group no session writes, so since 435
    // the authority check (which runs first) refuses it, WFO07 (42501),
    // before its shape is read; its recorded submitter admits nothing.
    let before = members(&pool, world_plan).await;
    let refused = add_member_as(
        &pool,
        &scoped,
        w.w,
        key,
        world_plan,
        step,
        serde_json::json!({"level": 2}),
        None,
    )
    .await;
    let (code, message) = refused.expect_err("a world-owned plan");
    assert_eq!(code, "42501", "a world-owned plan: {message}");
    assert!(
        message.starts_with("WFO07:"),
        "a world-owned plan: {message}"
    );
    assert_eq!(
        members(&pool, world_plan).await,
        before,
        "a world-owned plan: nothing written"
    );
}

/// An `executes` edge written on the harness's privileged session.
async fn harness_executes(pool: &PgPool, workflow: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', '{\"level\": 2}'::jsonb)",
    )
    .bind(workflow)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed an executes edge");
}

/// A PLANLESS row that is not its lineage's head (the row an earlier ingest
/// left behind, refilled by the workflow ingest) takes its whole plan in ONE
/// call, with the ingest's any-state dedup, each edge public in the plan's
/// group; once it has a plan, a further member is refused WFO08 (a non-head
/// plan is frozen), nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn the_414_definer_refills_a_planless_older_generation_once(pool: PgPool) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;
    let signer = AgentSigner::from_bytes(&[0x45; 32]).expect("signer");
    let signer_id = signer_agent(&pool, &signer).await;
    let key = EdgeSigningKey {
        signer: &signer,
        signer_id,
    };
    let old = plan(&pool, "m414-refill", 0, "public", w.g, Some(w.s)).await;
    plan(&pool, "m414-refill", 1, "public", w.g, Some(w.s)).await;
    let a = fixture::seed_public_claim(&pool, w.author, "m414 refill a").await;
    let b = fixture::seed_public_claim(&pool, w.author, "m414 refill b").await;
    let late = fixture::seed_public_claim(&pool, w.author, "m414 refill late").await;
    let viewer = Viewer::resolve(&pool, w.w).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    let out = EdgeRepository::create_plan_members_by_definer_signed_conn(
        &mut tx,
        Some(key),
        old,
        &[
            (a, serde_json::json!({"level": 2, "plan_index": 0})),
            (b, serde_json::json!({"level": 2, "plan_index": 1})),
        ],
        None,
        true,
    )
    .await
    .expect("the owner group's writer refills the planless older generation");
    tx.commit().await.expect("commit");
    assert_eq!(
        out.iter()
            .map(|(r, c)| (r.target_id, *c))
            .collect::<Vec<_>>(),
        vec![(a, true), (b, true)]
    );
    for (vis, owner, signer) in members(&pool, old).await {
        assert_eq!(
            (vis.as_str(), owner, signer),
            ("public", w.g, Some(signer_id))
        );
    }
    let before = members(&pool, old).await;
    let refused = add_member_as(
        &pool,
        &scoped,
        w.w,
        key,
        old,
        late,
        serde_json::json!({"level": 2}),
        None,
    )
    .await;
    let (code, message) = refused.expect_err("a non-head row with a plan is frozen");
    assert_eq!(code, "22023", "{message}");
    assert!(message.starts_with("WFO08:"), "{message}");
    assert_eq!(members(&pool, old).await, before, "nothing written");
}

/// A membership already in force is not written twice: the second call
/// returns the first edge, `created = false`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_414_definer_writes_a_membership_once(pool: PgPool) {
    let w = world(&pool).await;
    let scoped = app_scoped(&pool).await;
    let signer = AgentSigner::from_bytes(&[0x44; 32]).expect("signer");
    let signer_id = signer_agent(&pool, &signer).await;
    let key = EdgeSigningKey {
        signer: &signer,
        signer_id,
    };
    let step = fixture::seed_public_claim(&pool, w.author, "m414 once").await;
    let props = serde_json::json!({"level": 2, "plan_index": 0});
    let (first, created) = add_member_as(&pool, &scoped, w.w, key, w.wf, step, props.clone(), None)
        .await
        .expect("first");
    assert!(created);
    let (second, created) = add_member_as(
        &pool,
        &scoped,
        w.z,
        key,
        w.wf,
        step,
        props,
        admin_act(w.z_client),
    )
    .await
    .expect("second");
    assert_eq!((second, created), (first, false));
    assert_eq!(members(&pool, w.wf).await.len(), 1);
}
