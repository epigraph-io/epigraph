//! Migration 482's plan link definers (backlog 63018764):
//! `epigraph_add_plan_claim_link` (re-stated by 505 and 523, whose own migration
//! tests are `plan_claim_link_relationships_505.rs` and
//! `plan_claim_link_source_team_523.rs`), a workflow edit's link between two of a
//! plan's own claims where the caller does not write the source claim's group,
//! and `epigraph_remove_plan_step_link`, the `step_follows` link such an edit
//! takes out. Called the way the workflow tools call them
//! (`EdgeRepository::create_plan_claim_link_signed_conn`,
//! `remove_plan_step_link_conn`), or directly, on an
//! APPLICATION-ROLE transaction stamped from each principal, so the database's
//! own checks are what is measured, not the Rust gate in front of them:
//!
//! * both arms of the plan gate are admitted, and the link is public, owned by
//!   the SOURCE claim's group, signed, and audited once;
//! * a caller without live workflow authority is refused, nothing written;
//! * a pair outside the plan, and every other shape, is refused;
//! * another team's claim named in a plan of one's own opens no link from it;
//! * the plan's order and nesting are written on the plan's authority, and any
//!   other link by a writer of the source claim's team or the admin arm (523);
//! * the link is written once, the generic writer still refuses it, and
//!   retiring it any other way stays its owner's act;
//! * the removal takes the same admission and the same rule for the source,
//!   only the step link the source's group owns, and never a pair another
//!   workflow row executes.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::{EdgeSignatureRepository, EdgeSigningKey, PlanMemberAdminAct};
use epigraph_db::{
    CandidateDecision, CandidateStateRepository, DbError, EdgeRepository, ScopedPool,
    SessionGucMode, Viewer,
};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const WORLD: Uuid = Uuid::nil();

/// The application-role `ScopedPool` the request DSN is.
async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: row security binds epigraph_app");
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

/// A public `workflows` row in `group`, recording `submitter`.
async fn plan(pool: &PgPool, canonical: &str, group: Uuid, submitter: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, 0, $2, $3, 'public', $4)",
    )
    .bind(id)
    .bind(canonical)
    .bind(json!({ "epigraph_submitted_by": submitter.to_string() }))
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a workflows row");
    id
}

/// A claim of `group` with `labels`, in the plan of each of `plans`: a step, as
/// `add_step` records one, where it is labelled so.
async fn member(
    pool: &PgPool,
    author: Uuid,
    group: Uuid,
    visibility: &str,
    labels: &[&str],
    plans: &[Uuid],
) -> Uuid {
    let properties = if labels == STEP {
        json!({"level": 2, "kind": "workflow_step"})
    } else {
        json!({})
    };
    member_with(
        pool, author, group, visibility, labels, properties, 2, plans,
    )
    .await
}

/// [`member`] with the claim's `properties` and the `level` its `executes`
/// edges state spelled out.
#[allow(clippy::too_many_arguments)]
async fn member_with(
    pool: &PgPool,
    author: Uuid,
    group: Uuid,
    visibility: &str,
    labels: &[&str],
    properties: serde_json::Value,
    level: i32,
    plans: &[Uuid],
) -> Uuid {
    let id = Uuid::new_v4();
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels, properties) \
         VALUES ($1, 'm482 plan claim ' || $1::text, $2, 0.7, $3, true, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(id.as_bytes().repeat(2))
    .bind(author)
    .bind(visibility)
    .bind(group)
    .bind(&labels)
    .bind(&properties)
    .execute(pool)
    .await
    .expect("seed a claim");
    for wf in plans {
        executes(pool, *wf, id, level).await;
    }
    id
}

/// `claim` in the plan of `workflow`, at `level`.
async fn executes(pool: &PgPool, workflow: Uuid, claim: Uuid, level: i32) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', jsonb_build_object('level', $3::int))",
    )
    .bind(workflow)
    .bind(claim)
    .bind(level)
    .execute(pool)
    .await
    .expect("seed an executes edge");
}

/// An oauth client of `agent` granting `scopes`.
async fn client(pool: &PgPool, agent: Uuid, scopes: &[&str]) -> Uuid {
    let id = Uuid::new_v4();
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, 'm482-' || $1::text, 'm482 client', 'human', $2, $2, 'active', $3)",
    )
    .bind(id)
    .bind(&scopes)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the client record");
    id
}

fn act(client_id: Uuid) -> Option<PlanMemberAdminAct> {
    Some(PlanMemberAdminAct {
        client_id,
        token_jti: Uuid::new_v4(),
    })
}

const STEP: &[&str] = &["workflow_step"];

fn phase_kind() -> serde_json::Value {
    json!({"level": 1, "kind": "workflow_step"})
}

/// * `w` writes team `g`; `s` recorded itself as submitter of the public plan
///   `wf` of `g` and writes no team; `n` is an outsider.
/// * `z` holds an active `claims:admin` client `z_client` and an ungranted one,
///   `z_bare`, and writes no team either.
/// * `phase`, `one`, `two`: public claims of `g` in the plan. `added`: a step of
///   the plan that `z`'s own group owns, as one it added.
struct World {
    pool: PgPool,
    scoped: ScopedPool,
    signer: AgentSigner,
    signer_id: Uuid,
    g: Uuid,
    w: Uuid,
    s: Uuid,
    n: Uuid,
    n_g: Uuid,
    z: Uuid,
    z_g: Uuid,
    z_client: Uuid,
    z_bare: Uuid,
    wf: Uuid,
    phase: Uuid,
    one: Uuid,
    two: Uuid,
    added: Uuid,
}

async fn world(pool: PgPool) -> World {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (m, _) = fixture::seed_human_operator(&pool, "m482-team-admin").await;
    let g = fixture::verb_team_group(&pool, "m482-team", m).await;
    let (w, _) = fixture::seed_human_operator(&pool, "m482-team-writer").await;
    fixture::verb_team_group_add(&pool, g, w, "writer").await;
    let (s, _) = fixture::seed_human_operator(&pool, "m482-submitter").await;
    let (n, n_g) = fixture::seed_human_operator(&pool, "m482-outsider").await;
    let (z, z_g) = fixture::seed_human_operator(&pool, "m482-admin").await;
    let z_client = client(&pool, z, &["claims:admin"]).await;
    let z_bare = client(&pool, z, &["claims:write"]).await;
    let wf = plan(&pool, "m482-plan", g, s).await;
    let phase = member_with(&pool, w, g, "public", STEP, phase_kind(), 1, &[wf]).await;
    let one = member(&pool, w, g, "public", STEP, &[wf]).await;
    let two = member(&pool, w, g, "public", STEP, &[wf]).await;
    let added = member(&pool, z, z_g, "public", STEP, &[wf]).await;
    let signer = AgentSigner::from_bytes(&[0x48; 32]).expect("signer");
    let (signer_id, _) = fixture::seed_agent_with_group(&pool, "m482-signer").await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(signer_id)
        .bind(signer.public_key().as_slice())
        .execute(&pool)
        .await
        .expect("register the signer's key");
    World {
        scoped: app_scoped(&pool).await,
        pool,
        signer,
        signer_id,
        g,
        w,
        s,
        n,
        n_g,
        z,
        z_g,
        z_client,
        z_bare,
        wf,
        phase,
        one,
        two,
        added,
    }
}

/// The leading code of a refusal and its SQLSTATE (`LNK01` and `WFO08` reach
/// the repository's callers as coded refusals, each registered for one).
fn code(e: DbError) -> (String, String) {
    if e.is_source_claim_link_refusal() {
        return ("LNK01".into(), "42501".into());
    }
    if e.is_plan_shape_refusal() {
        return ("WFO08".into(), "22023".into());
    }
    match e {
        DbError::QueryFailed { source } => {
            let d = source.as_database_error().expect("a database error");
            (
                d.message().split(':').next().unwrap_or_default().into(),
                d.code().map(|c| c.to_string()).unwrap_or_default(),
            )
        }
        other => panic!("an unexpected error: {other}"),
    }
}

/// One call of the definer, spelled out.
#[derive(Clone)]
struct Raw {
    workflow: Uuid,
    source: Uuid,
    target: Uuid,
    relationship: &'static str,
    properties: serde_json::Value,
    digest: Option<Vec<u8>>,
}

impl World {
    /// The workflow tools' write, committed on success.
    async fn link(
        &self,
        agent: Uuid,
        workflow: Uuid,
        (source, target, relationship): (Uuid, Uuid, &str),
        admin: Option<PlanMemberAdminAct>,
        any_state: bool,
    ) -> Result<(Uuid, bool), (String, String)> {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        let key = EdgeSigningKey {
            signer: &self.signer,
            signer_id: self.signer_id,
        };
        let (row, created) = EdgeRepository::create_plan_claim_link_signed_conn(
            &mut tx,
            Some(key),
            workflow,
            source,
            target,
            relationship,
            json!({}),
            admin,
            any_state,
        )
        .await
        .map_err(code)?;
        tx.commit().await.expect("commit");
        Ok((row.id, created))
    }

    /// The definer called directly, as `z` with its granted client.
    async fn raw(&self, call: Raw) -> Result<(), (String, String)> {
        self.raw_as(self.z, Some(self.z_client), call).await
    }

    /// The definer called directly, as `agent` presenting `client`.
    async fn raw_as(
        &self,
        agent: Uuid,
        client: Option<Uuid>,
        call: Raw,
    ) -> Result<(), (String, String)> {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        let conn: &mut PgConnection = &mut tx;
        sqlx::query(
            "SELECT * FROM public.epigraph_add_plan_claim_link($1, $2, $3, $4, $5, \
                 gen_random_uuid(), now(), $6, NULL, NULL, $7, gen_random_uuid(), false)",
        )
        .bind(call.workflow)
        .bind(call.source)
        .bind(call.target)
        .bind(call.relationship)
        .bind(call.properties)
        .bind(call.digest)
        .bind(client)
        .execute(conn)
        .await
        .map_err(|e| code(DbError::from(e)))?;
        tx.commit().await.expect("commit");
        Ok(())
    }

    /// `(claim links, definer audit rows)`.
    async fn written(&self) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM edges \
                      WHERE source_type = 'claim' AND target_type = 'claim'), \
                    (SELECT count(*) FROM security_events \
                      WHERE event_type = 'workflows.plan_claim_link_write')",
        )
        .fetch_one(&self.pool)
        .await
        .expect("count")
    }

    /// Rows `agent`'s `sql` (`$1` the edge) changes on the application role.
    async fn changes(&self, agent: Uuid, sql: &'static str, edge: Uuid) -> u64 {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        let n = sqlx::query(sql)
            .bind(edge)
            .execute(&mut *tx)
            .await
            .expect("the statement runs")
            .rows_affected();
        tx.commit().await.expect("commit");
        n
    }
}

/// Both arms of the plan gate write every chain relationship out of a claim
/// they do not write for. The link belongs to the SOURCE claim's group, never
/// the caller's, verifies, and leaves one audit row naming the arm.
#[sqlx::test(migrations = "../../migrations")]
async fn each_arm_of_the_plan_gate_links_the_plans_own_claims(pool: PgPool) {
    let w = world(pool).await;
    let reader = fixture::public_viewer(&w.pool).await;
    // (arm, caller, admin act, source, target, relationship, owner)
    let cases = [
        (
            "admin",
            w.z,
            act(w.z_client),
            w.phase,
            w.added,
            "decomposes_to",
            w.g,
        ),
        (
            "admin",
            w.z,
            act(w.z_client),
            w.one,
            w.two,
            "step_follows",
            w.g,
        ),
        (
            "admin",
            w.z,
            act(w.z_client),
            w.phase,
            w.one,
            "phase_follows",
            w.g,
        ),
        (
            "owner_group_writer",
            w.w,
            None,
            w.added,
            w.two,
            "step_follows",
            w.z_g,
        ),
    ];
    for (arm, agent, admin, source, target, relationship, owner) in cases {
        let what = format!("{arm} {relationship}");
        let (edge, created) = w
            .link(agent, w.wf, (source, target, relationship), admin, false)
            .await
            .unwrap_or_else(|e| panic!("{what} is admitted: {e:?}"));
        assert!(created, "{what}");
        let stored: (String, Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT visibility::text, owner_group_id, signer_id FROM edges WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(&w.pool)
        .await
        .expect("the stored edge");
        assert_eq!(
            stored,
            ("public".into(), owner, Some(w.signer_id)),
            "{what}"
        );
        let mut conn = w.pool.acquire().await.expect("acquire");
        let check = EdgeSignatureRepository::verify_conn(&mut conn, &reader, edge)
            .await
            .expect("verify")
            .expect("the edge is readable");
        assert!(
            check.signature_valid && check.content_matches == Some(true),
            "{what}: {check:?}"
        );
        let audit: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT details->>'arm', details->>'acting_agent', details->>'edge_owner', \
                    details->>'client_id' \
               FROM security_events \
              WHERE event_type = 'workflows.plan_claim_link_write' \
                AND details->>'edge_id' = $1::text",
        )
        .bind(edge)
        .fetch_all(&w.pool)
        .await
        .expect("audit rows");
        assert_eq!(
            audit,
            [(
                arm.to_string(),
                agent.to_string(),
                owner.to_string(),
                admin.map(|a| a.client_id.to_string())
            )],
            "{what}"
        );
    }
}

/// No live workflow authority, no link: the database refuses `WFO07` and
/// writes nothing, the recorded submitter included.
#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_without_workflow_authority_links_nothing(pool: PgPool) {
    let w = world(pool).await;
    let pair = (w.one, w.two, "step_follows");
    for (who, agent, admin) in [
        ("the recorded submitter", w.s, None),
        ("an outsider", w.n, None),
        ("an admin passing no client", w.z, None),
        ("an ungranted client", w.z, act(w.z_bare)),
        ("another person's client", w.n, act(w.z_client)),
    ] {
        let refused = w.link(agent, w.wf, pair, admin, false).await;
        assert_eq!(refused, Err(("WFO07".into(), "42501".into())), "{who}");
        assert_eq!(w.written().await, (0, 0), "{who}: nothing written");
    }
    w.link(w.z, w.wf, pair, act(w.z_client), false)
        .await
        .expect("PREMISE: the same pair is open to the granted admin");
}

/// An admitted caller gets nothing but a link between two public claims in
/// force in THAT plan, shaped as a workflow edit writes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_outside_the_plan_and_any_other_shape_is_refused(pool: PgPool) {
    let w = world(pool).await;
    let other = plan(&w.pool, "m482-other", w.g, w.s).await;
    let elsewhere = member(&w.pool, w.w, w.g, "public", STEP, &[other]).await;
    let loose = member(&w.pool, w.w, w.g, "public", STEP, &[]).await;
    let private = member(&w.pool, w.z, w.z_g, "group", STEP, &[w.wf]).await;
    let ownerless = member(&w.pool, w.w, WORLD, "public", STEP, &[w.wf]).await;
    let removed = member(&w.pool, w.w, w.g, "public", STEP, &[w.wf]).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE target_id = $1")
        .bind(removed)
        .execute(&w.pool)
        .await
        .expect("the step left the plan");
    let good = Raw {
        workflow: w.wf,
        source: w.one,
        target: w.two,
        relationship: "step_follows",
        properties: json!({}),
        digest: None,
    };
    let to = |target| Raw {
        target,
        ..good.clone()
    };
    let from = |source| Raw {
        source,
        ..good.clone()
    };
    let named = |relationship| Raw {
        relationship,
        ..good.clone()
    };
    let with = |properties| Raw {
        properties,
        ..good.clone()
    };
    for (what, call) in [
        ("a target of another plan", to(elsewhere)),
        ("a source of another plan", from(elsewhere)),
        ("a target in no plan", to(loose)),
        ("a source in no plan", from(loose)),
        ("a target taken out of the plan", to(removed)),
        ("a source taken out of the plan", from(removed)),
        ("a private target", to(private)),
        ("a private source", from(private)),
        ("a source with no team", from(ownerless)),
        ("one claim twice", to(w.one)),
        ("supersedes", named("supersedes")),
        ("CORROBORATED", named("CORROBORATED")),
        ("same_as", named("same_as")),
        ("retracts", named("retracts")),
        ("superseded_by", named("superseded_by")),
        ("executes", named("executes")),
        ("AUTHORED", named("AUTHORED")),
        ("a spelling no writer stores", named("SUPPORTS")),
        ("no relationship", named(" ")),
        ("a foreign property", with(json!({"owner": "me"}))),
        ("properties that are no object", with(json!([]))),
        (
            "half an attestation",
            Raw {
                digest: Some(vec![0; 32]),
                ..good.clone()
            },
        ),
    ] {
        let refused = w.raw(call).await;
        assert_eq!(refused, Err(("WFO08".into(), "22023".into())), "{what}");
        assert_eq!(w.written().await, (0, 0), "{what}: nothing written");
    }
    w.raw(good)
        .await
        .expect("PREMISE: the plain call is admitted");
    assert_eq!(w.written().await, (1, 1));
}

/// What the definer writes: the plan's own chain and hierarchy, then the
/// cross-references of an extraction.
const ACCEPTED: [&str; 16] = [
    "decomposes_to",
    "step_follows",
    "phase_follows",
    "supports",
    "contradicts",
    "refutes",
    "corroborates",
    "elaborates",
    "generalizes",
    "specializes",
    "refines",
    "qualifies",
    "cites",
    "relates_to",
    "alternative_of",
    "shifted_to",
];

/// A cross-reference of an extraction is written in each relationship of the
/// closed list.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cross_reference_is_one_of_the_claim_to_claim_relationships(pool: PgPool) {
    let w = world(pool).await;
    for (i, relationship) in ACCEPTED[3..].iter().copied().enumerate() {
        w.raw(Raw {
            workflow: w.wf,
            source: w.one,
            target: w.two,
            relationship,
            properties: json!({"rationale": "stated", "strength": 0.5}),
            digest: None,
        })
        .await
        .unwrap_or_else(|e| panic!("{relationship}: {e:?}"));
        let n = i64::try_from(i + 1).expect("small");
        assert_eq!(w.written().await, (n, n), "{relationship}");
    }
}

/// A public link already stored is the answer in any relationship, with nothing
/// written; the same relationship as a NEW link is refused, and the text names
/// it and every one the definer takes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stored_link_is_answered_before_its_relationship_is_judged(pool: PgPool) {
    let w = world(pool).await;
    let stored = w.seed_link(w.one, w.two, "enables", None).await;
    let retired = w.seed_link(w.one, w.phase, "enables", None).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE id = $1")
        .bind(retired)
        .execute(&w.pool)
        .await
        .expect("retire it");
    let hidden = w.seed_link(w.one, w.added, "enables", None).await;
    let sealed: String = sqlx::query_scalar(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2 WHERE id = $1 \
         RETURNING visibility::text",
    )
    .bind(hidden)
    .bind(w.n_g)
    .fetch_one(&w.pool)
    .await
    .expect("another group's private link");
    assert_eq!(sealed, "group", "PREMISE");
    let z = act(w.z_client);
    for any_state in [true, false] {
        assert_eq!(
            w.link(w.z, w.wf, (w.one, w.two, "enables"), z, any_state)
                .await,
            Ok((stored, false)),
            "in force, any_state {any_state}"
        );
    }
    assert_eq!(
        w.link(w.z, w.wf, (w.one, w.phase, "enables"), z, true)
            .await,
        Ok((retired, false)),
        "a retired link repeated by an ingest"
    );
    for (what, target, any_state) in [
        ("the retired link again", w.phase, false),
        ("a link the caller cannot read", w.added, true),
    ] {
        assert_eq!(
            w.link(w.z, w.wf, (w.one, target, "enables"), z, any_state)
                .await,
            Err(("WFO08".into(), "22023".into())),
            "{what}"
        );
    }
    // The gate still comes first: a stored link is no answer to an outsider.
    assert_eq!(
        w.link(w.n, w.wf, (w.one, w.two, "enables"), None, true)
            .await,
        Err(("WFO07".into(), "42501".into()))
    );
    assert_eq!(w.written().await, (3, 0), "nothing written");

    let viewer = Viewer::resolve(&w.pool, w.z).await.expect("resolve");
    let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
    let refused = EdgeRepository::create_plan_claim_link_signed_conn(
        &mut tx,
        None,
        w.wf,
        w.one,
        w.added,
        "enables",
        json!({}),
        z,
        true,
    )
    .await
    .expect_err("not a relationship it writes");
    assert!(refused.is_plan_shape_refusal(), "{refused:?}");
    let text = refused.to_string();
    for name in ["\"enables\""].into_iter().chain(ACCEPTED) {
        assert!(text.contains(name), "{name}: {text}");
    }
}

/// The two relationships a pair of claims holds once. `alternative_of` is
/// symmetric: the link stored the other way round is the answer, with its own
/// ends, and nothing is written. Every other relationship has a direction: the
/// reverse of a stored `supports` is a new link, and of a stored `shifted_to` a
/// contradiction, which 358's pair index refuses.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stored_alternative_is_found_in_either_direction(pool: PgPool) {
    let w = world(pool).await;
    let z = act(w.z_client);
    let alternative = w.seed_link(w.two, w.one, "alternative_of", None).await;
    let retired = w.seed_link(w.phase, w.one, "alternative_of", None).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE id = $1")
        .bind(retired)
        .execute(&w.pool)
        .await
        .expect("retire it");
    for (source, target) in [(w.one, w.two), (w.two, w.one)] {
        for any_state in [true, false] {
            let viewer = Viewer::resolve(&w.pool, w.z).await.expect("resolve");
            let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
            let (row, created) = EdgeRepository::create_plan_claim_link_signed_conn(
                &mut tx,
                None,
                w.wf,
                source,
                target,
                "alternative_of",
                json!({}),
                z,
                any_state,
            )
            .await
            .expect("the stored pair is the answer");
            assert_eq!(
                (row.id, row.source_id, row.target_id, created),
                (alternative, w.two, w.one, false),
                "any_state {any_state}"
            );
        }
    }
    let pair = (w.one, w.phase, "alternative_of");
    assert_eq!(
        w.link(w.z, w.wf, pair, z, true).await,
        Ok((retired, false)),
        "a retired pair repeated by an ingest"
    );
    assert_eq!(w.written().await, (2, 0), "nothing written");
    let (again, created) = w
        .link(w.z, w.wf, pair, z, false)
        .await
        .expect("a retired pair does not stop a new one");
    assert!(created && again != retired);
    assert_eq!(w.written().await, (3, 1));

    w.seed_link(w.two, w.one, "supports", None).await;
    let (_, created) = w
        .link(w.z, w.wf, (w.one, w.two, "supports"), z, true)
        .await
        .expect("a link of the other direction");
    assert!(created, "supports has a direction");

    let succession = (w.one, w.two, "shifted_to");
    let (shifted, created) = w
        .link(w.z, w.wf, succession, z, true)
        .await
        .expect("a new succession");
    assert!(created);
    assert_eq!(
        w.link(w.z, w.wf, succession, z, true).await,
        Ok((shifted, false))
    );
    let before = w.written().await;
    let viewer = Viewer::resolve(&w.pool, w.z).await.expect("resolve");
    let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
    let refused = EdgeRepository::create_plan_claim_link_signed_conn(
        &mut tx,
        None,
        w.wf,
        w.two,
        w.one,
        "shifted_to",
        json!({}),
        z,
        true,
    )
    .await
    .expect_err("the reverse of a stored succession");
    assert!(refused.is_pair_link_refusal(), "{refused:?}");
    drop(tx);
    assert_eq!(w.written().await, before, "nothing written");
}

/// `w` writes team `g`, so its links out of the team's steps are ordinary
/// inserts; `z` writes no team, so its go through the definer. Each as `(caller,
/// admin act)`.
fn both_paths(w: &World) -> [(&'static str, Uuid, Option<PlanMemberAdminAct>); 2] {
    [("ordinary", w.w, None), ("definer", w.z, act(w.z_client))]
}

impl World {
    /// As [`Self::link`], signed or not, with the row and the error whole.
    async fn state(
        &self,
        (agent, admin): (Uuid, Option<PlanMemberAdminAct>),
        (source, target, relationship): (Uuid, Uuid, &str),
        signed: bool,
        any_state: bool,
    ) -> Result<(epigraph_db::EdgeRow, bool), DbError> {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        let out = EdgeRepository::create_plan_claim_link_signed_conn(
            &mut tx,
            signed.then_some(EdgeSigningKey {
                signer: &self.signer,
                signer_id: self.signer_id,
            }),
            self.wf,
            source,
            target,
            relationship,
            json!({}),
            admin,
            any_state,
        )
        .await;
        // Refused or not, the caller's transaction is still usable.
        sqlx::query("SELECT 1")
            .execute(&mut *tx)
            .await
            .expect("the transaction survives the refusal");
        tx.commit().await.expect("commit");
        out
    }
}

/// The ordinary insert finds a stored `alternative_of` either way round, as the
/// definer does, and answers its own ends; a retired one is the answer for an
/// ingest only.
#[sqlx::test(migrations = "../../migrations")]
async fn the_ordinary_insert_finds_an_alternative_in_either_direction(pool: PgPool) {
    let w = world(pool).await;
    let stored = w.seed_link(w.two, w.one, "alternative_of", None).await;
    let retired = w.seed_link(w.phase, w.one, "alternative_of", None).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE id = $1")
        .bind(retired)
        .execute(&w.pool)
        .await
        .expect("retire it");
    for (source, target) in [(w.one, w.two), (w.two, w.one)] {
        for (signed, any_state) in [(true, true), (false, true), (true, false), (false, false)] {
            let (row, created) = w
                .state(
                    (w.w, None),
                    (source, target, "alternative_of"),
                    signed,
                    any_state,
                )
                .await
                .expect("the stored link is the answer");
            assert_eq!(
                (row.id, row.source_id, row.target_id, created),
                (stored, w.two, w.one, false),
                "signed {signed}, any_state {any_state}"
            );
        }
    }
    let (row, created) = w
        .state((w.w, None), (w.one, w.phase, "alternative_of"), true, true)
        .await
        .expect("a retired pair repeated by an ingest");
    assert_eq!((row.id, created), (retired, false));
    assert_eq!(w.written().await, (2, 0), "nothing written");
    // Every other relationship has a direction.
    w.seed_link(w.two, w.one, "supports", None).await;
    let (_, created) = w
        .state((w.w, None), (w.one, w.two, "supports"), true, true)
        .await
        .expect("a link of the other direction");
    assert!(created);
}

/// A link of the pair that the caller cannot read: one refusal for both
/// relationships, on both paths, signed or not, in either direction. It names
/// neither the relationship nor a stored link.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_link_the_caller_cannot_read_is_a_neutral_refusal(pool: PgPool) {
    let w = world(pool).await;
    for relationship in ["alternative_of", "shifted_to"] {
        let hidden = w.seed_link(w.one, w.two, relationship, None).await;
        sqlx::query("UPDATE edges SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(hidden)
            .bind(w.n_g)
            .execute(&w.pool)
            .await
            .expect("another group's private link");
    }
    let before = w.written().await;
    for (path, agent, admin) in both_paths(&w) {
        for relationship in ["alternative_of", "shifted_to"] {
            for (source, target) in [(w.one, w.two), (w.two, w.one)] {
                for signed in [true, false] {
                    let refused = w
                        .state((agent, admin), (source, target, relationship), signed, true)
                        .await
                        .expect_err("the pair is taken");
                    assert!(refused.is_pair_link_refusal(), "{path}: {refused:?}");
                    let DbError::Refused { kind, message } = refused else {
                        panic!("{path}: {refused:?}")
                    };
                    assert_eq!(kind, epigraph_db::RefusalKind::State);
                    assert_eq!(
                        message,
                        epigraph_db::PAIR_LINK_REFUSAL,
                        "{path} {relationship}"
                    );
                }
            }
        }
    }
    for word in ["already", "exist", "alternative_of", "shifted_to", "edge"] {
        assert!(!epigraph_db::PAIR_LINK_REFUSAL.contains(word), "{word}");
    }
    assert_eq!(w.written().await, before, "nothing written");
}

/// Two sessions state one pair at once, the other way round: the second waits
/// for the first. When the first commits, a second `alternative_of` is answered
/// with the first's link, and a reversed `shifted_to` is refused by name; when
/// it rolls back, the second writes its own.
#[sqlx::test(migrations = "../../migrations")]
async fn of_two_opposite_links_in_flight_one_is_stored(pool: PgPool) {
    let w = world(pool).await;
    let mut pairs = Vec::new();
    for _ in 0..16 {
        let a = member(&w.pool, w.w, w.g, "public", STEP, &[w.wf]).await;
        let b = member(&w.pool, w.w, w.g, "public", STEP, &[w.wf]).await;
        pairs.push((a, b));
    }
    for (path, agent, admin) in both_paths(&w) {
        for relationship in ["alternative_of", "shifted_to"] {
            for (commits, signed) in [(true, true), (true, false), (false, true), (false, false)] {
                let what = format!(
                    "{path} {relationship}, the first commits: {commits}, signed: {signed}"
                );
                let (a, b) = pairs.pop().expect("a fresh pair");
                let viewer = Viewer::resolve(&w.pool, w.w).await.expect("resolve");
                let mut first = w.scoped.begin_as(&viewer).await.expect("begin_as");
                let (held, created) =
                    EdgeRepository::create_if_absent_including_retracted_signed_conn(
                        &mut first,
                        None,
                        a,
                        "claim",
                        b,
                        "claim",
                        relationship,
                        None,
                        None,
                        None,
                    )
                    .await
                    .expect("the first session's link");
                assert!(created, "{what}");
                let second = w.state((agent, admin), (b, a, relationship), signed, true);
                let release = async {
                    a_session_waits(&w.pool).await;
                    if commits {
                        first.commit().await.expect("commit");
                    } else {
                        first.rollback().await.expect("rollback");
                    }
                };
                let (second, ()) = tokio::join!(second, release);
                match (second, commits, relationship) {
                    (Ok((row, created)), true, "alternative_of") => assert_eq!(
                        (row.id, row.source_id, row.target_id, created),
                        (held.id, a, b, false),
                        "{what}"
                    ),
                    (Err(DbError::Refused { message, .. }), true, "shifted_to") => {
                        assert_eq!(message, epigraph_db::SHIFTED_TO_PAIR_REFUSAL, "{what}");
                    }
                    (Ok((row, created)), false, _) => assert!(
                        created && (row.source_id, row.target_id) == (b, a),
                        "{what}"
                    ),
                    (other, ..) => panic!("{what}: {other:?}"),
                }
                let stored: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM edges WHERE relationship = $1 \
                        AND source_id IN ($2, $3) AND target_id IN ($2, $3)",
                )
                .bind(relationship)
                .bind(a)
                .bind(b)
                .fetch_one(&w.pool)
                .await
                .expect("count");
                assert_eq!(stored, 1, "{what}");
            }
        }
    }
}

/// Returns once a session of this database waits for another's transaction.
async fn a_session_waits(pool: &PgPool) {
    for _ in 0..600 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                             WHERE a.datname = current_database() \
                               AND cardinality(pg_blocking_pids(a.pid)) > 0)",
        )
        .fetch_one(pool)
        .await
        .expect("read the waits");
        if blocked {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no session waited: the two writers never met");
}

/// The two relationships open nothing outside a plan edit: without authority
/// over the plan (`WFO07`), out of another team's step named in a plan of one's
/// own, or through the ordinary writer (`LNK01`), nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_alternative_or_succession_out_of_a_teams_step_needs_its_plan(pool: PgPool) {
    let w = world(pool).await;
    let mine = plan(&w.pool, "m482-mine", w.n_g, w.n).await;
    let my_step = member(&w.pool, w.n, w.n_g, "public", STEP, &[mine]).await;
    let shared = member(&w.pool, w.w, w.g, "public", STEP, &[w.wf, mine]).await;
    for relationship in ["alternative_of", "shifted_to"] {
        let before = w.written().await;
        assert_eq!(
            w.link(w.n, w.wf, (w.one, w.two, relationship), None, true)
                .await,
            Err(("WFO07".into(), "42501".into())),
            "{relationship}: no authority over the plan"
        );
        assert_eq!(
            w.link(w.n, mine, (shared, my_step, relationship), None, true)
                .await,
            Err(("LNK01".into(), "42501".into())),
            "{relationship}: another team's step"
        );
        let viewer = Viewer::resolve(&w.pool, w.z).await.expect("resolve");
        let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
        let generic = EdgeRepository::create_if_not_exists_signed_conn(
            &mut tx,
            None,
            w.one,
            "claim",
            w.two,
            "claim",
            relationship,
            None,
            None,
            None,
        )
        .await
        .expect_err("the ordinary writer keeps the rule");
        assert!(generic.is_source_claim_link_refusal(), "{generic}");
        drop(tx);
        assert_eq!(w.written().await, before, "{relationship}: nothing written");

        let (edge, _) = w
            .link(
                w.z,
                w.wf,
                (w.one, w.two, relationship),
                act(w.z_client),
                true,
            )
            .await
            .expect("PREMISE: the same pair is open to the plan's admitted editor");
        let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&w.pool)
            .await
            .expect("the edge");
        assert_eq!(owner, w.g, "{relationship}: the step's team owns it");
        let after = w.written().await;
        assert_eq!(after, (before.0 + 1, before.1 + 1), "one link, one record");
    }
}

/// Naming another team's claim in a plan of one's own opens no link from it:
/// neither a step of that team's workflow nor a claim that is no step.
#[sqlx::test(migrations = "../../migrations")]
async fn another_teams_claim_in_ones_own_plan_is_no_link_source(pool: PgPool) {
    let w = world(pool).await;
    let mine = plan(&w.pool, "m482-mine", w.n_g, w.n).await;
    let my_step = member(&w.pool, w.n, w.n_g, "public", STEP, &[mine]).await;
    let shared_step = member(&w.pool, w.w, w.g, "public", STEP, &[w.wf, mine]).await;
    let plain = member(&w.pool, w.w, w.g, "public", &[], &[mine]).await;
    for (what, source) in [("a shared step", shared_step), ("a plain claim", plain)] {
        let refused = w
            .link(w.n, mine, (source, my_step, "step_follows"), None, false)
            .await;
        assert_eq!(refused, Err(("LNK01".into(), "42501".into())), "{what}");
        assert_eq!(w.written().await, (0, 0), "{what}: nothing written");
    }
    let (edge, _) = w
        .link(
            w.n,
            mine,
            (my_step, shared_step, "step_follows"),
            None,
            false,
        )
        .await
        .expect("a link from the caller's own claim is the ordinary write");
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(&w.pool)
        .await
        .expect("the edge");
    assert_eq!(owner, w.n_g);
    assert_eq!(w.written().await, (1, 0), "and not the definer's");
}

/// The link is written once; the generic writer refuses the same pair; the
/// admin that wrote it neither patches nor retires it, the team does; and a
/// retired link is answered or written again as the caller asked.
#[sqlx::test(migrations = "../../migrations")]
async fn the_link_is_written_once_and_is_the_teams_to_retire(pool: PgPool) {
    const PATCH: &str = "UPDATE edges SET properties = '{\"strength\": 1}' WHERE id = $1";
    const RETIRE: &str = "UPDATE edges SET valid_to = now() - interval '1 second' WHERE id = $1";
    let w = world(pool).await;
    let pair = (w.one, w.two, "step_follows");

    let viewer = Viewer::resolve(&w.pool, w.z).await.expect("resolve");
    let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
    let generic = EdgeRepository::create_if_not_exists_signed_conn(
        &mut tx,
        None,
        w.one,
        "claim",
        w.two,
        "claim",
        "step_follows",
        None,
        None,
        None,
    )
    .await
    .expect_err("the generic writer keeps the rule");
    assert!(generic.is_source_claim_link_refusal(), "{generic}");
    drop(tx);

    let (edge, created) = w
        .link(w.z, w.wf, pair, act(w.z_client), false)
        .await
        .expect("the admin's edit");
    assert!(created);
    assert_eq!(
        w.link(w.z, w.wf, pair, act(w.z_client), false).await,
        Ok((edge, false)),
        "the same link again"
    );
    assert_eq!(w.written().await, (1, 1));

    for sql in [PATCH, RETIRE] {
        assert_eq!(w.changes(w.z, sql, edge).await, 0, "the admin: {sql}");
    }
    assert_eq!(w.changes(w.w, RETIRE, edge).await, 1, "the team retires it");
    assert_eq!(
        w.link(w.z, w.wf, pair, act(w.z_client), true).await,
        Ok((edge, false)),
        "an ingest's re-run does not restore a retired link"
    );
    let (again, created) = w
        .link(w.z, w.wf, pair, act(w.z_client), false)
        .await
        .expect("a step edit writes it anew");
    assert!(created && again != edge);
}

/// Either definer, by name.
#[derive(Clone, Copy, Debug)]
enum Verb {
    Add,
    Remove,
}

const VERBS: [Verb; 2] = [Verb::Add, Verb::Remove];

/// Call `verb` for `source -step_follows-> target` on `conn`: the links it
/// removed, or 1 for an add.
async fn verb_on(
    conn: &mut PgConnection,
    verb: Verb,
    workflow: Uuid,
    (source, target): (Uuid, Uuid),
    client: Option<Uuid>,
) -> Result<i64, (String, String)> {
    let sql = match verb {
        Verb::Add => {
            "SELECT count(*) FROM public.epigraph_add_plan_claim_link($1, $2, $3, 'step_follows', \
                 '{}'::jsonb, gen_random_uuid(), now(), NULL, NULL, NULL, $4, \
                 gen_random_uuid(), false)"
        }
        Verb::Remove => {
            "SELECT public.epigraph_remove_plan_step_link($1, $2, $3, $4, gen_random_uuid())"
        }
    };
    sqlx::query_scalar(sql)
        .bind(workflow)
        .bind(source)
        .bind(target)
        .bind(client)
        .fetch_one(conn)
        .await
        .map_err(|e| code(DbError::from(e)))
}

impl World {
    /// A link as a workflow edit or the harness leaves it: owned by the group
    /// `edges_tenancy` stamps, or by `owner` as a row written before 482.
    async fn seed_link(
        &self,
        source: Uuid,
        target: Uuid,
        relationship: &str,
        owner: Option<Uuid>,
    ) -> Uuid {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
        )
        .bind(source)
        .bind(target)
        .bind(relationship)
        .fetch_one(&self.pool)
        .await
        .expect("seed a link");
        if let Some(owner) = owner {
            sqlx::query("UPDATE edges SET owner_group_id = $2 WHERE id = $1")
                .bind(id)
                .bind(owner)
                .execute(&self.pool)
                .await
                .expect("the owner it was written with");
            let stored: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .expect("the seeded link");
            assert_eq!(stored, owner, "PREMISE: the seeded owner stands");
        }
        id
    }

    /// The workflow tools' removal, committed on success.
    async fn unlink(
        &self,
        agent: Uuid,
        workflow: Uuid,
        (source, target): (Uuid, Uuid),
        admin: Option<PlanMemberAdminAct>,
    ) -> Result<u64, (String, String)> {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        let n =
            EdgeRepository::remove_plan_step_link_conn(&mut tx, workflow, source, target, admin)
                .await
                .map_err(code)?;
        tx.commit().await.expect("commit");
        Ok(n)
    }

    /// `(claim links, removal audit rows)`.
    async fn removed(&self) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM edges \
                      WHERE source_type = 'claim' AND target_type = 'claim'), \
                    (SELECT count(*) FROM security_events \
                      WHERE event_type = 'workflows.plan_step_link_remove')",
        )
        .fetch_one(&self.pool)
        .await
        .expect("count")
    }

    /// `sql` on the harness's own connection.
    async fn harness(&self, sql: &str) {
        sqlx::raw_sql(sql)
            .execute(&self.pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

/// Both arms take out the step link between two of the plan's own claims, a
/// retracted one and one whose source another group owns included, and leave
/// every other link of the pair. One audit row per link names the arm and the
/// link's owner.
#[sqlx::test(migrations = "../../migrations")]
async fn each_arm_of_the_plan_gate_removes_the_plans_own_step_link(pool: PgPool) {
    let w = world(pool).await;
    let kept = w.seed_link(w.one, w.two, "supports", None).await;
    let back = w.seed_link(w.two, w.one, "step_follows", None).await;
    for (arm, agent, admin, source, target, owner) in [
        ("admin", w.z, act(w.z_client), w.one, w.two, w.g),
        ("owner_group_writer", w.w, None, w.added, w.two, w.z_g),
    ] {
        let live = w.seed_link(source, target, "step_follows", None).await;
        let retracted = w.seed_link(source, target, "step_follows", None).await;
        sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE id = $1")
            .bind(retracted)
            .execute(&w.pool)
            .await
            .expect("retract");
        assert_eq!(
            w.unlink(agent, w.wf, (source, target), admin).await,
            Ok(2),
            "{arm}"
        );
        let mut audit: Vec<(Uuid, String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT (details->>'edge_id')::uuid, details->>'arm', details->>'acting_agent', \
                    details->>'edge_owner', details->>'client_id' \
               FROM security_events \
              WHERE event_type = 'workflows.plan_step_link_remove' \
                AND details->>'source_claim_id' = $1::text \
                AND details->>'target_claim_id' = $2::text \
                AND details->>'relationship' = 'step_follows' \
                AND details->>'workflow_id' = $3::text",
        )
        .bind(source)
        .bind(target)
        .bind(w.wf)
        .fetch_all(&w.pool)
        .await
        .expect("audit rows");
        audit.sort();
        let mut want = [live, retracted].map(|edge| {
            (
                edge,
                arm.to_string(),
                agent.to_string(),
                owner.to_string(),
                admin.map(|a| a.client_id.to_string()),
            )
        });
        want.sort();
        assert_eq!(audit, want, "{arm}");
        assert_eq!(
            w.unlink(agent, w.wf, (source, target), admin).await,
            Ok(0),
            "{arm}: nothing left to remove"
        );
    }
    let left: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_type = 'claim' AND target_type = 'claim' ORDER BY id",
    )
    .fetch_all(&w.pool)
    .await
    .expect("the links left");
    let mut want = vec![kept, back];
    want.sort();
    assert_eq!(
        left, want,
        "another relation, and the other direction, stay"
    );
}

/// What the removal does not reach: a caller without workflow authority, a
/// pair outside the plan, a source that is not the plan's own, a pair another
/// workflow row executes, and a link its source claim's group does not own.
#[sqlx::test(migrations = "../../migrations")]
async fn no_other_link_is_removed(pool: PgPool) {
    let w = world(pool).await;
    let other = plan(&w.pool, "m482-other", w.g, w.s).await;
    let elsewhere = member(&w.pool, w.w, w.g, "public", STEP, &[other]).await;
    let loose = member(&w.pool, w.w, w.g, "public", STEP, &[]).await;
    let ownerless = member(&w.pool, w.w, WORLD, "public", STEP, &[w.wf]).await;
    let next = plan(&w.pool, "m482-next", w.g, w.s).await;
    let shared = [
        member(&w.pool, w.w, w.g, "public", STEP, &[w.wf, next]).await,
        member(&w.pool, w.w, w.g, "public", STEP, &[w.wf, next]).await,
    ];
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE source_id = $1")
        .bind(next)
        .execute(&w.pool)
        .await
        .expect("the other row's memberships are out of force");
    let mine = plan(&w.pool, "m482-mine", w.n_g, w.n).await;
    let my_step = member(&w.pool, w.n, w.n_g, "public", STEP, &[mine]).await;
    let foreign = member(&w.pool, w.w, w.g, "public", STEP, &[mine, other]).await;
    let gone = [
        member(&w.pool, w.w, w.g, "public", STEP, &[w.wf]).await,
        member(&w.pool, w.w, w.g, "public", STEP, &[w.wf]).await,
    ];
    sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 minute' WHERE target_id = ANY($1)",
    )
    .bind(gone)
    .execute(&w.pool)
    .await
    .expect("both steps left the plan");
    let pairs = [
        (w.one, w.two),
        (elsewhere, w.two),
        (w.one, loose),
        (ownerless, w.two),
        (shared[0], shared[1]),
        (foreign, my_step),
        (gone[0], gone[1]),
    ];
    for (source, target) in pairs {
        w.seed_link(source, target, "step_follows", None).await;
    }
    let all = i64::try_from(pairs.len()).expect("small");

    let z = act(w.z_client);
    let shape = ("WFO08", "22023");
    for (what, agent, workflow, pair, admin, want) in [
        (
            "the recorded submitter",
            w.s,
            w.wf,
            pairs[0],
            None,
            ("WFO07", "42501"),
        ),
        ("an outsider", w.n, w.wf, pairs[0], None, ("WFO07", "42501")),
        (
            "an ungranted client",
            w.z,
            w.wf,
            pairs[0],
            act(w.z_bare),
            ("WFO07", "42501"),
        ),
        (
            "another person's client",
            w.n,
            w.wf,
            pairs[0],
            z,
            ("WFO07", "42501"),
        ),
        ("a source of another plan", w.z, w.wf, pairs[1], z, shape),
        ("a target in no plan", w.z, w.wf, pairs[2], z, shape),
        ("a source with no team", w.z, w.wf, pairs[3], z, shape),
        ("a pair another row executed", w.z, w.wf, pairs[4], z, shape),
        (
            "another team's step",
            w.n,
            mine,
            pairs[5],
            None,
            ("LNK01", "42501"),
        ),
        (
            "two steps no longer in the plan",
            w.z,
            w.wf,
            pairs[6],
            z,
            shape,
        ),
        ("one claim twice", w.z, w.wf, (w.one, w.one), z, shape),
    ] {
        assert_eq!(
            w.unlink(agent, workflow, pair, admin).await,
            Err((want.0.into(), want.1.into())),
            "{what}"
        );
        assert_eq!(w.removed().await, (all, 0), "{what}: nothing removed");
    }

    // A link another group owns (written before 482, or before its source
    // moved) is not this function's: it stays, and the count says so.
    let old = w.seed_link(w.two, w.one, "step_follows", Some(w.n_g)).await;
    assert_eq!(w.unlink(w.z, w.wf, (w.two, w.one), z).await, Ok(0));
    assert_eq!(w.removed().await, (all + 1, 0));
    sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(old)
        .execute(&w.pool)
        .await
        .expect("clean up");

    assert_eq!(
        w.unlink(w.z, w.wf, pairs[0], z).await,
        Ok(1),
        "PREMISE: the plain pair is open to the granted admin"
    );
}

/// A step put back after its removal: one end is out of the plan, the other in
/// it, and the old link goes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_to_a_step_taken_out_of_the_plan_is_removed(pool: PgPool) {
    let w = world(pool).await;
    w.seed_link(w.one, w.two, "step_follows", None).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 minute' WHERE target_id = $1")
        .bind(w.two)
        .execute(&w.pool)
        .await
        .expect("the step left the plan");
    let n = w.unlink(w.z, w.wf, (w.one, w.two), act(w.z_client)).await;
    assert_eq!(n, Ok(1));
    assert_eq!(w.removed().await, (0, 1));
}

/// The belief rows keyed on the link go as when its owner deletes it: the
/// session's own with the act, any other writer's to the maintenance replay,
/// named by one deferral.
#[sqlx::test(migrations = "../../migrations")]
async fn the_belief_rows_keyed_on_the_link_are_withdrawn_with_it(pool: PgPool) {
    let w = world(pool).await;
    let edge = w.seed_link(w.one, w.two, "step_follows", None).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses) \
         VALUES ('m482-frame', 'm482', ARRAY['T', 'F']) RETURNING id",
    )
    .fetch_one(&w.pool)
    .await
    .expect("a frame");
    for (agent, group) in [(w.z, w.z_g), (w.w, w.g)] {
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                         masses, visibility, owner_group_id) \
             VALUES ($1, $2, $3, 'edge', $4, '{\"0,1\": 1.0}'::jsonb, 'public', $5)",
        )
        .bind(w.two)
        .bind(frame)
        .bind(agent)
        .bind(edge)
        .bind(group)
        .execute(&w.pool)
        .await
        .expect("a belief row keyed on the link");
    }
    // The harness session writes for no group; each row is its writer's.
    sqlx::query(
        "UPDATE mass_functions SET owner_group_id = $2 WHERE slot_id = $1 AND source_agent_id = $3",
    )
    .bind(edge)
    .bind(w.z_g)
    .bind(w.z)
    .execute(&w.pool)
    .await
    .expect("the admin's own row");
    let owners = || async {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT owner_group_id FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1 \
              ORDER BY owner_group_id",
        )
        .bind(edge)
        .fetch_all(&w.pool)
        .await
        .expect("the belief rows")
    };
    let mut both = vec![w.z_g, w.g];
    both.sort();
    assert_eq!(owners().await, both, "PREMISE: one row of each writer");

    assert_eq!(
        w.unlink(w.z, w.wf, (w.one, w.two), act(w.z_client)).await,
        Ok(1)
    );
    assert_eq!(owners().await, [w.g], "the other writer's is the replay's");
    let deferred: Vec<(Option<Uuid>, bool, serde_json::Value)> = sqlx::query_as(
        "SELECT agent_id, success, details->'trigger' FROM security_events \
          WHERE event_type = 'cascade.deferred' AND details->>'cause' = 'edge_retract'",
    )
    .fetch_all(&w.pool)
    .await
    .expect("deferrals");
    assert_eq!(
        deferred,
        [(
            Some(w.z),
            false,
            json!({"agent_id": w.z, "oauth": null, "subject_id": edge, "object_id": null,
                   "sources": [w.two]})
        )]
    );
}

/// Both definers decide on what is live at the call, not on what the session
/// was stamped with, and on nothing but it: each case below is the admitted
/// call with one fact changed.
#[sqlx::test(migrations = "../../migrations")]
async fn both_definers_decide_on_live_authority(pool: PgPool) {
    let w = world(pool).await;
    w.seed_link(w.one, w.two, "step_follows", None).await;
    // The add's pair has no link yet, so an admitted add writes one.
    let pair = |verb| match verb {
        Verb::Add => (w.two, w.phase),
        Verb::Remove => (w.one, w.two),
    };
    let writer = Viewer::resolve(&w.pool, w.w).await.expect("resolve");
    let admin = Viewer::resolve(&w.pool, w.z).await.expect("resolve");
    let refused = |c: &str| Err((c.to_string(), "42501".to_string()));
    for verb in VERBS {
        // PREMISE: each arm is admitted, rolled back.
        for (viewer, client) in [(&writer, None), (&admin, Some(w.z_client))] {
            let mut tx = w.scoped.begin_as(viewer).await.expect("begin_as");
            assert_eq!(
                verb_on(&mut tx, verb, w.wf, pair(verb), client).await,
                Ok(1),
                "PREMISE: {verb:?}"
            );
        }

        let mut tx = w.scoped.begin_as(&writer).await.expect("begin_as");
        sqlx::query("SELECT set_config('epigraph.writable_group_ids', '', true)")
            .execute(&mut *tx)
            .await
            .expect("clear the stamp");
        assert_eq!(
            verb_on(&mut tx, verb, w.wf, pair(verb), None).await,
            refused("WFO07"),
            "{verb:?}: a session not stamped for the group"
        );
        drop(tx);

        for status in ["pending", "suspended", "revoked"] {
            sqlx::query("UPDATE oauth_clients SET status = $2 WHERE id = $1")
                .bind(w.z_client)
                .bind(status)
                .execute(&w.pool)
                .await
                .expect("the client's status");
            let mut tx = w.scoped.begin_as(&admin).await.expect("begin_as");
            assert_eq!(
                verb_on(&mut tx, verb, w.wf, pair(verb), Some(w.z_client)).await,
                refused("WFO07"),
                "{verb:?}: a {status} client"
            );
        }
        sqlx::query("UPDATE oauth_clients SET status = 'active' WHERE id = $1")
            .bind(w.z_client)
            .execute(&w.pool)
            .await
            .expect("active again");
    }

    // A member revoked after the session was stamped.
    for verb in VERBS {
        let mut tx = w.scoped.begin_as(&writer).await.expect("begin_as");
        sqlx::query(
            "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
        )
        .bind(w.g)
        .bind(w.w)
        .execute(&w.pool)
        .await
        .expect("revoke");
        assert_eq!(
            verb_on(&mut tx, verb, w.wf, pair(verb), None).await,
            refused("WFO07"),
            "{verb:?}: a member revoked after the stamp"
        );
        drop(tx);
        sqlx::query(
            "UPDATE group_memberships SET revoked_at = NULL WHERE group_id = $1 AND agent_id = $2",
        )
        .bind(w.g)
        .bind(w.w)
        .execute(&w.pool)
        .await
        .expect("restore");
    }
    assert_eq!(w.removed().await, (1, 0), "nothing written or removed");
}

/// An elevated session edits no plan (`WFO01`); with agent scopes armed an
/// agent holding none is refused by the scope's own code (`AGS01`); and a row
/// the database stored or kept otherwise than asked is refused (`WFO09`).
#[sqlx::test(migrations = "../../migrations")]
async fn both_definers_keep_the_elevation_scope_and_stored_row_checks(pool: PgPool) {
    let w = world(pool).await;
    w.seed_link(w.one, w.two, "step_follows", None).await;
    let pair = |verb| match verb {
        Verb::Add => (w.two, w.phase),
        Verb::Remove => (w.one, w.two),
    };
    // An operated agent seated in the team: a member, and no person.
    let (operator, operator_g) = fixture::seed_human_operator(&w.pool, "m482-operator").await;
    let (agent, _) = fixture::seed_agent_with_group(&w.pool, "m482-agent").await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(agent)
    .bind(operator)
    .bind(operator_g)
    .execute(&w.pool)
    .await
    .expect("link the agent to its operator");
    fixture::verb_team_group_add(&w.pool, w.g, operator, "writer").await;
    fixture::verb_team_group_add(&w.pool, w.g, agent, "writer").await;
    let as_ = |a: Uuid| {
        let w = &w;
        async move {
            let v = Viewer::resolve(&w.pool, a).await.expect("resolve");
            w.scoped.begin_as(&v).await.expect("begin_as")
        }
    };
    let elevated = "CREATE OR REPLACE FUNCTION public.epigraph_is_elevated() RETURNS boolean \
                    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
                    AS 'SELECT ";
    let refused = |c: &str| Err((c.to_string(), "42501".to_string()));

    for verb in VERBS {
        w.harness(&format!("{elevated}true'")).await;
        let mut tx = as_(w.w).await;
        assert_eq!(
            verb_on(&mut tx, verb, w.wf, pair(verb), None).await,
            refused("WFO01"),
            "{verb:?}: elevated"
        );
        drop(tx);
        w.harness(&format!("{elevated}false'")).await;
    }

    for verb in VERBS {
        w.harness(
            "CREATE FUNCTION public.m482_other_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
                 IF TG_OP = 'DELETE' THEN RETURN NULL; END IF; \
                 NEW.owner_group_id := '00000000-0000-0000-0000-000000000000'; RETURN NEW; END $$; \
             CREATE TRIGGER zzz_m482_other_row BEFORE INSERT OR DELETE ON public.edges \
                 FOR EACH ROW EXECUTE FUNCTION public.m482_other_row();",
        )
        .await;
        let mut tx = as_(w.z).await;
        assert_eq!(
            verb_on(&mut tx, verb, w.wf, pair(verb), Some(w.z_client)).await,
            refused("WFO09"),
            "{verb:?}: the database stored or kept another row"
        );
        drop(tx);
        w.harness("DROP TRIGGER zzz_m482_other_row ON public.edges")
            .await;
        w.harness("DROP FUNCTION public.m482_other_row()").await;
    }

    for verb in VERBS {
        let mut tx = as_(agent).await;
        assert_eq!(
            verb_on(&mut tx, verb, w.wf, pair(verb), None).await,
            Ok(1),
            "PREMISE: {verb:?}: the seated agent is admitted while scopes are off"
        );
    }
    w.harness(
        "UPDATE public.agent_scope_arming \
            SET armed = true, changed_at = now(), changed_by = session_user, \
                reason = 'plan link definer scope test'",
    )
    .await;
    for verb in VERBS {
        let mut tx = as_(agent).await;
        assert_eq!(
            verb_on(&mut tx, verb, w.wf, pair(verb), None).await,
            refused("AGS01"),
            "{verb:?}: an armed scope"
        );
    }
    assert_eq!(w.removed().await, (1, 0), "nothing written or removed");
}

/// A public step no workflow has executed is not the plan's own because the
/// caller has just named it there.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_only_the_caller_put_in_the_plan_is_no_link_source(pool: PgPool) {
    let w = world(pool).await;
    let mine = plan(&w.pool, "m482-mine", w.n_g, w.n).await;
    let my_step = member(&w.pool, w.n, w.n_g, "public", STEP, &[mine]).await;
    let theirs = member(&w.pool, w.w, w.g, "public", STEP, &[]).await;
    let viewer = Viewer::resolve(&w.pool, w.n).await.expect("resolve");
    let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', '{\"level\": 2}'::jsonb)",
    )
    .bind(mine)
    .bind(theirs)
    .execute(&mut *tx)
    .await
    .expect("PREMISE: a plan's writer may name a public claim in it");
    tx.commit().await.expect("commit");
    for verb in VERBS {
        if matches!(verb, Verb::Remove) {
            w.seed_link(theirs, my_step, "step_follows", None).await;
        }
        let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
        assert_eq!(
            verb_on(&mut tx, verb, mine, (theirs, my_step), None).await,
            Err(("LNK01".into(), "42501".into())),
            "{verb:?}"
        );
    }
    assert_eq!(w.removed().await, (1, 0));
}

/// The two definers state one admission and one rule for the source claim. Only
/// the add asks more (523): a removal takes out a `step_follows` link, which is
/// structure.
#[sqlx::test(migrations = "../../migrations")]
async fn the_two_definers_share_their_admission_and_source_rule(pool: PgPool) {
    let bodies: Vec<String> = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE proname IN ('epigraph_add_plan_claim_link', \
                                                      'epigraph_remove_plan_step_link') \
          ORDER BY proname",
    )
    .fetch_all(&pool)
    .await
    .expect("the bodies");
    let [a, b] = bodies.as_slice() else {
        panic!("two definers, one body each: {}", bodies.len())
    };
    let part = |body: &str, from: &str, to: &str| {
        let start = body.find(from).unwrap_or_else(|| panic!("{from:?}"));
        let end = body[start..].find(to).unwrap_or_else(|| panic!("{to:?}"));
        body[start..start + end].to_string()
    };
    for (from, to) in [
        ("IF public.epigraph_is_elevated()", "'edge_write');"),
        (
            "SELECT public.epigraph_edge_claim_source_owner(",
            "IF v_group IS NULL",
        ),
    ] {
        assert_eq!(part(a, from, to), part(b, from, to));
    }
    assert!(
        a.contains("v_structural"),
        "the add tells the two kinds apart"
    );
    assert!(!b.contains("v_structural"), "the removal does not");
}

/// A later generation of the team's workflow that a second team `h` owns, which
/// reuses the first team's thesis, phases and steps and adds its own.
struct Later {
    /// Writes `h` only; writes both teams.
    v: Uuid,
    both: Uuid,
    h: Uuid,
    wf: Uuid,
    thesis: Uuid,
    my_phase: Uuid,
    my_step: Uuid,
    /// An evolved step: its level and lineage, no kind and no label.
    my_evolved: Uuid,
    my_operation: Uuid,
}

async fn later(w: &World) -> Later {
    let (m, _) = fixture::seed_human_operator(&w.pool, "m523-team-admin").await;
    let h = fixture::verb_team_group(&w.pool, "m523-team", m).await;
    let (v, _) = fixture::seed_human_operator(&w.pool, "m523-writer").await;
    fixture::verb_team_group_add(&w.pool, h, v, "writer").await;
    let (both, _) = fixture::seed_human_operator(&w.pool, "m523-both").await;
    fixture::verb_team_group_add(&w.pool, h, both, "writer").await;
    fixture::verb_team_group_add(&w.pool, w.g, both, "writer").await;
    let wf = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, 'm482-plan', 1, 'm482-plan', '{}'::jsonb, 'public', $2)",
    )
    .bind(wf)
    .bind(h)
    .execute(&w.pool)
    .await
    .expect("the later generation");
    for (claim, level) in [(w.phase, 1), (w.one, 2), (w.two, 2)] {
        executes(&w.pool, wf, claim, level).await;
    }
    let thesis = member_with(
        &w.pool,
        w.w,
        w.g,
        "public",
        &["workflow_thesis"],
        json!({"level": 0, "kind": "workflow_thesis"}),
        0,
        &[w.wf, wf],
    )
    .await;
    let my_phase = member_with(&w.pool, v, h, "public", STEP, phase_kind(), 1, &[wf]).await;
    let my_step = member(&w.pool, v, h, "public", STEP, &[wf]).await;
    let my_evolved = member_with(&w.pool, v, h, "public", &[], json!({"level": 2}), 2, &[wf]).await;
    sqlx::query("UPDATE claims SET step_lineage_id = gen_random_uuid() WHERE id = $1")
        .bind(my_evolved)
        .execute(&w.pool)
        .await
        .expect("an evolved step's lineage");
    let my_operation = member_with(
        &w.pool,
        v,
        h,
        "public",
        &["workflow_atom"],
        json!({"level": 3, "kind": "workflow_atom"}),
        3,
        &[wf],
    )
    .await;
    Later {
        v,
        both,
        h,
        wf,
        thesis,
        my_phase,
        my_step,
        my_evolved,
        my_operation,
    }
}

impl Later {
    fn call(&self, source: Uuid, target: Uuid, relationship: &'static str) -> Raw {
        Raw {
            workflow: self.wf,
            source,
            target,
            relationship,
            properties: json!({}),
            digest: None,
        }
    }
}

fn lnk01<T>() -> Result<T, (String, String)> {
    Err(("LNK01".into(), "42501".into()))
}

/// The plan's order and nesting out of a reused claim are open to a writer of
/// the generation's team; each link is the source claim's team's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_generations_team_orders_and_nests_its_plan(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    for (source, target, relationship) in [
        (l.thesis, l.my_phase, "decomposes_to"),
        (w.phase, l.my_step, "decomposes_to"),
        (w.phase, l.my_phase, "phase_follows"),
        (w.one, l.my_step, "step_follows"),
        (w.one, l.my_evolved, "step_follows"),
    ] {
        let (edge, created) = w
            .link(l.v, l.wf, (source, target, relationship), None, false)
            .await
            .unwrap_or_else(|e| panic!("{relationship}: {e:?}"));
        let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&w.pool)
            .await
            .expect("the edge");
        assert_eq!((created, owner), (true, w.g), "{relationship}");
    }
    assert_eq!(w.written().await, (5, 5));
}

/// Any other link out of a reused claim takes a writer of the team that owns
/// it, or the admin arm: whatever its relationship is called, it is judged by
/// the level and kind of both claims and by their level in this plan.
#[sqlx::test(migrations = "../../migrations")]
async fn any_other_link_takes_a_writer_of_the_source_claims_team(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let odd = member_with(
        &w.pool,
        l.v,
        l.h,
        "public",
        STEP,
        json!({"level": 2, "kind": "workflow_step"}),
        3,
        &[l.wf],
    )
    .await;
    let unkind = member_with(
        &w.pool,
        l.v,
        l.h,
        "public",
        &[],
        json!({"level": 2}),
        2,
        &[l.wf],
    )
    .await;
    // The first team's own, of no kind; its generation executes it alone.
    let plans = [w.wf, l.wf];
    let plain = member_with(
        &w.pool,
        w.w,
        w.g,
        "public",
        STEP,
        json!({"level": 2}),
        2,
        &plans,
    )
    .await;
    sqlx::query("UPDATE claims SET labels = '{workflow_thesis}' WHERE id = $1")
        .bind(plain)
        .execute(&w.pool)
        .await
        .expect("a label that is no step's");
    // A step's level and a lineage, of another kind: the first team's, then the
    // second's.
    let kind = || json!({"level": 2, "kind": "workflow_thesis"});
    let from_other = member_with(&w.pool, w.w, w.g, "public", &[], kind(), 2, &plans).await;
    let to_other = member_with(&w.pool, l.v, l.h, "public", &[], kind(), 2, &[l.wf]).await;
    sqlx::query("UPDATE claims SET step_lineage_id = gen_random_uuid() WHERE id = ANY ($1)")
        .bind([from_other, to_other])
        .execute(&w.pool)
        .await
        .expect("their lineages");
    // A step of the first team's that the second's plan holds at level 3.
    let step = json!({"level": 2, "kind": "workflow_step"});
    let from_odd = member_with(&w.pool, w.w, w.g, "public", STEP, step, 3, &plans).await;
    // Its `executes` edges say level 2, the claim itself says 1.
    let shallow = member_with(&w.pool, w.w, w.g, "public", STEP, phase_kind(), 2, &plans).await;
    // Its `executes` edge says level 1, the claim itself says 2.
    let deep = member_with(
        &w.pool,
        l.v,
        l.h,
        "public",
        STEP,
        json!({"level": 2, "kind": "workflow_step"}),
        1,
        &[l.wf],
    )
    .await;
    let stated = Raw {
        properties: json!({"rationale": "stated"}),
        ..l.call(w.one, l.my_step, "step_follows")
    };
    let mut calls = vec![
        (
            "a step's operation",
            l.call(w.one, l.my_operation, "decomposes_to"),
        ),
        (
            "a step under a step",
            l.call(w.one, l.my_step, "decomposes_to"),
        ),
        (
            "a step under a thesis",
            l.call(l.thesis, l.my_step, "decomposes_to"),
        ),
        (
            "an operation under a phase",
            l.call(w.phase, l.my_operation, "decomposes_to"),
        ),
        (
            "an operation after a step",
            l.call(w.one, l.my_operation, "step_follows"),
        ),
        (
            "a step after a phase",
            l.call(w.phase, l.my_step, "step_follows"),
        ),
        (
            "a phase after a step",
            l.call(w.one, l.my_phase, "phase_follows"),
        ),
        ("steps as phases", l.call(w.one, l.my_step, "phase_follows")),
        (
            "phases as steps",
            l.call(w.phase, l.my_phase, "step_follows"),
        ),
        (
            "a step this plan holds at another level",
            l.call(w.one, odd, "step_follows"),
        ),
        (
            "a claim with neither kind nor lineage",
            l.call(w.one, unkind, "step_follows"),
        ),
        (
            "out of a claim with neither kind nor lineage",
            l.call(plain, l.my_step, "step_follows"),
        ),
        (
            "a thesis over a claim of another level",
            l.call(l.thesis, deep, "decomposes_to"),
        ),
        (
            "out of a step this plan holds at another level",
            l.call(from_odd, l.my_step, "step_follows"),
        ),
        (
            "out of a claim of another kind with a lineage",
            l.call(from_other, l.my_step, "step_follows"),
        ),
        (
            "to a claim of another kind with a lineage",
            l.call(w.one, to_other, "step_follows"),
        ),
        (
            "out of a claim of another level",
            l.call(shallow, l.my_step, "step_follows"),
        ),
        ("an order with a rationale", stated),
    ];
    calls.extend(
        ACCEPTED[3..]
            .iter()
            .map(|r| (*r, l.call(w.one, l.my_step, r))),
    );
    // A membership that has ended says nothing about a claim's level.
    w.harness(&format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, valid_from, valid_to) \
         VALUES ('{}', 'workflow', '{}', 'claim', 'executes', '{{\"level\": 3}}', \
                 now() - interval '2 hours', now() - interval '1 hour')",
        l.wf, l.my_step
    ))
    .await;
    let after = l.call(w.two, l.my_step, "step_follows");
    w.orders(&l, &after, "a step held at another level before")
        .await;
    let count = i64::try_from(calls.len()).expect("small");
    for (what, call) in &calls {
        assert_eq!(w.raw_as(l.v, None, call.clone()).await, lnk01(), "{what}");
        assert_eq!(w.written().await, (0, 0), "{what}: nothing written");
    }
    // The same calls, by those who may.
    let v_client = client(&w.pool, l.v, &["claims:admin"]).await;
    for (who, agent, client, arm) in [
        ("a writer of both teams", l.both, None, "owner_group_writer"),
        ("an admin", w.z, Some(w.z_client), "admin"),
        (
            "a writer of the plan with an admin grant",
            l.v,
            Some(v_client),
            "admin",
        ),
    ] {
        // 407 (`DCR01`) lets a session that writes neither attach above no root,
        // so each target has a parent of its own team.
        for target in [l.my_step, l.my_operation, deep] {
            w.seed_link(l.my_phase, target, "decomposes_to", None).await;
        }
        for (what, call) in &calls {
            w.raw_as(agent, client, call.clone())
                .await
                .unwrap_or_else(|e| panic!("{who}, {what}: {e:?}"));
        }
        let audit: Vec<(String, i64)> = sqlx::query_as(
            "SELECT details->>'arm', count(*) FROM security_events \
              WHERE event_type = 'workflows.plan_claim_link_write' \
                AND details->>'acting_agent' = $1::text AND details->>'edge_owner' = $2::text \
                AND (details->>'client_id') IS NOT DISTINCT FROM $3::text \
              GROUP BY 1",
        )
        .bind(agent)
        .bind(w.g)
        .bind(client)
        .fetch_all(&w.pool)
        .await
        .expect("audit rows");
        assert_eq!(audit, [(arm.to_string(), count)], "{who}");
        sqlx::query("DELETE FROM edges WHERE source_type = 'claim' AND target_type = 'claim'")
            .execute(&w.pool)
            .await
            .expect("clear the links");
    }
    // The first team's writer, over its own generation.
    w.raw_as(
        w.w,
        None,
        Raw {
            workflow: w.wf,
            ..l.call(w.one, w.two, "supports")
        },
    )
    .await
    .expect("the first team's writer");
}

/// A writer of the source's team counts only while the membership is live and
/// the session is stamped for that team.
#[sqlx::test(migrations = "../../migrations")]
async fn the_source_teams_authority_is_read_live(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let viewer = Viewer::resolve(&w.pool, l.both).await.expect("resolve");
    let supports = "SELECT count(*) FROM public.epigraph_add_plan_claim_link($1, $2, $3, \
                    'supports', '{}'::jsonb, gen_random_uuid(), now(), NULL, NULL, NULL, NULL, \
                    NULL, false)";
    for (what, stamp, revoke, admitted) in [
        ("PREMISE: live and stamped", false, false, true),
        ("not stamped for the source's team", true, false, false),
        ("revoked after the stamp", false, true, false),
    ] {
        let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
        if stamp {
            let left: String = sqlx::query_scalar(
                "SELECT set_config('epigraph.writable_group_ids', \
                        array_to_string(array_remove(public.epigraph_writable_groups(), $1), ','), \
                        true)",
            )
            .bind(w.g)
            .fetch_one(&mut *tx)
            .await
            .expect("narrow the stamp");
            assert!(left.contains(&l.h.to_string()), "PREMISE: {left}");
        }
        if revoke {
            sqlx::query(
                "UPDATE group_memberships SET revoked_at = now() \
                  WHERE group_id = $1 AND agent_id = $2",
            )
            .bind(w.g)
            .bind(l.both)
            .execute(&w.pool)
            .await
            .expect("revoke");
        }
        let got = sqlx::query_scalar::<_, i64>(supports)
            .bind(l.wf)
            .bind(w.one)
            .bind(l.my_step)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| code(DbError::from(e)));
        let want = if admitted { Ok(1) } else { lnk01() };
        assert_eq!(got, want, "{what}");
    }
}

/// A public link already stored is answered to a caller who could not write
/// it; one the caller cannot read is refused as if it were not there.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stored_statement_is_answered_and_a_private_one_is_not_told(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let stored = w.seed_link(w.one, w.two, "supports", None).await;
    let hidden = w.seed_link(w.one, l.my_step, "supports", None).await;
    sqlx::query("UPDATE edges SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(hidden)
        .bind(w.g)
        .execute(&w.pool)
        .await
        .expect("a private link");
    assert_eq!(
        w.link(l.v, l.wf, (w.one, w.two, "supports"), None, true)
            .await,
        Ok((stored, false))
    );
    let viewer = Viewer::resolve(&w.pool, l.v).await.expect("resolve");
    let mut texts = Vec::new();
    for target in [l.my_step, l.my_evolved] {
        let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
        let refused = EdgeRepository::create_plan_claim_link_signed_conn(
            &mut tx,
            None,
            l.wf,
            w.one,
            target,
            "supports",
            json!({}),
            None,
            true,
        )
        .await
        .expect_err("not the caller's to write");
        assert!(refused.is_source_claim_link_refusal(), "{refused:?}");
        texts.push(refused.to_string());
    }
    assert_eq!(
        texts[0], texts[1],
        "one text, with or without a private link"
    );
    assert_eq!(w.written().await, (2, 0), "nothing written");
}

impl World {
    /// A public `source -supports-> target` staged for review (417).
    async fn staged(&self, source: Uuid, target: Uuid) -> Uuid {
        self.staged_as(source, target, "supports").await
    }

    async fn staged_as(&self, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state) \
             VALUES ($1, 'claim', $2, 'claim', $3, 'candidate') RETURNING id",
        )
        .bind(source)
        .bind(target)
        .bind(relationship)
        .fetch_one(&self.pool)
        .await
        .expect("stage a link")
    }

    /// The review of `edge` by the source claims' team.
    async fn review(&self, edge: Uuid, decision: CandidateDecision) {
        let reason = (decision == CandidateDecision::Reject).then_some("not what it says");
        let viewer = Viewer::resolve(&self.pool, self.w).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        let decided =
            CandidateStateRepository::decide_edges(&mut tx, &viewer, &[edge], decision, reason)
                .await
                .expect("the review");
        tx.commit().await.expect("commit");
        assert_eq!(decided.len(), 1, "PREMISE: the team reviews its link");
    }

    /// `(state, reviewed)` of a link.
    async fn review_state(&self, edge: Uuid) -> (String, bool) {
        sqlx::query_as(
            "SELECT candidate_state::text, candidate_decided_at IS NOT NULL FROM edges \
              WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(&self.pool)
        .await
        .expect("the staged link")
    }
}

/// A link waiting for review, or rejected in one, is not the plan's link: the
/// same link stated by a workflow edit is asked for and written as a new one,
/// in either re-run mode, and the staged row stays as its team left it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_that_is_not_live_is_not_already_there(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let mut written = 0;
    for (target, rejected, any_state) in [
        (w.two, false, false),
        (l.my_step, false, true),
        (l.my_evolved, true, false),
        (l.my_operation, true, true),
    ] {
        let what = format!("rejected {rejected}, any state {any_state}");
        let staged = w.staged(w.one, target).await;
        if rejected {
            w.review(staged, CandidateDecision::Reject).await;
        }
        let before = w.review_state(staged).await;
        let link = (w.one, target, "supports");
        assert_eq!(
            w.link(l.v, l.wf, link, None, any_state).await,
            lnk01(),
            "{what}: it is judged as a new link"
        );
        let (live, created) = w
            .link(w.z, l.wf, link, act(w.z_client), any_state)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(created && live != staged, "{what}: a live link of its own");
        written += 1;
        assert_eq!(w.review_state(live).await, ("committed".into(), false));
        assert_eq!(
            w.review_state(staged).await,
            before,
            "{what}: the staged link is neither accepted nor rejected"
        );
        for (agent, admin) in [(l.v, None), (w.z, act(w.z_client))] {
            assert_eq!(
                w.link(agent, l.wf, link, admin, any_state).await,
                Ok((live, false)),
                "{what}: the live one is the answer"
            );
        }
        assert_eq!(w.written().await, (2 * written, written), "{what}");
        if !rejected {
            w.review(staged, CandidateDecision::Commit).await;
        }
    }
}

/// A plan never makes a link live that waits for review or was rejected in one,
/// unless its writer may write that link anyway: every relationship that states
/// something about the source claim is refused to a writer of the plan alone. A
/// writer of the source's team states it anew, once, beside the reviewed row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_does_not_go_around_a_review(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    for relationship in [
        "supports",
        "contradicts",
        "refutes",
        "corroborates",
        "elaborates",
        "generalizes",
        "specializes",
        "qualifies",
        "cites",
    ] {
        for (target, rejected) in [(l.my_step, false), (w.two, true)] {
            let what = format!("{relationship}, rejected {rejected}");
            let staged = w.staged_as(w.one, target, relationship).await;
            if rejected {
                w.review(staged, CandidateDecision::Reject).await;
            }
            let (state, rows) = (w.review_state(staged).await, w.written().await);
            let link = (w.one, target, relationship);
            for any_state in [false, true] {
                let refused = w.link(l.v, l.wf, link, None, any_state).await;
                assert_eq!(refused, lnk01(), "{what}");
            }
            assert_eq!(w.written().await, rows, "{what}: nothing written");

            for _ in 0..2 {
                w.raw_as(l.both, None, l.call(w.one, target, relationship))
                    .await
                    .unwrap_or_else(|e| panic!("{what}: {e:?}"));
            }
            let live: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
                    AND relationship = $3 AND candidate_state = 'committed'",
            )
            .bind(w.one)
            .bind(target)
            .bind(relationship)
            .fetch_one(&w.pool)
            .await
            .expect("live links");
            assert_eq!(live, 1, "{what}: a new statement, once");
            assert_eq!(w.review_state(staged).await, state, "{what}");
        }
    }
}

/// A link accepted in review is the plan's link, whoever may write a new one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_accepted_in_review_is_already_there(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let accepted = w.staged(w.one, w.two).await;
    w.review(accepted, CandidateDecision::Commit).await;
    for (agent, admin) in [(l.v, None), (w.z, act(w.z_client))] {
        for any_state in [false, true] {
            assert_eq!(
                w.link(agent, l.wf, (w.one, w.two, "supports"), admin, any_state)
                    .await,
                Ok((accepted, false))
            );
        }
    }
    assert_eq!(w.written().await, (1, 0), "nothing written");
}

/// A step's operation decides whether the step's belief is its own or derived
/// (`epigraph_claim_is_compound`), so only the step's team or the admin arm
/// writes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reused_step_stays_a_leaf_until_its_team_gives_it_an_operation(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let compound = || async {
        sqlx::query_scalar::<_, bool>("SELECT public.epigraph_claim_is_compound($1)")
            .bind(w.one)
            .fetch_one(&w.pool)
            .await
            .expect("compound?")
    };
    assert!(!compound().await, "PREMISE: a leaf");
    let operation = l.call(w.one, l.my_operation, "decomposes_to");
    assert_eq!(w.raw_as(l.v, None, operation.clone()).await, lnk01());
    for (relationship, target) in [("step_follows", l.my_step), ("step_follows", l.my_evolved)] {
        w.raw_as(l.v, None, l.call(w.one, target, relationship))
            .await
            .expect("the plan's order");
    }
    assert!(!compound().await, "the later generation left it a leaf");
    w.raw_as(l.both, None, operation)
        .await
        .expect("a writer of the step's team");
    assert!(compound().await, "PREMISE: such a link makes it a compound");
}

/// What the definer answers about an order between two claims alone.
const ORDER_CASES: [(&str, i32); 2] = [("step_follows", 2), ("phase_follows", 1)];

fn step_or_phase(level: i32) -> serde_json::Value {
    json!({"level": level, "kind": "workflow_step"})
}

impl World {
    /// One claim of the first team per entry, in its generation, and in the
    /// later one where the entry says so.
    async fn chain_of(&self, l: &Later, level: i32, shared: &[bool]) -> Vec<Uuid> {
        let mut out = Vec::new();
        for shared in shared {
            let both = [self.wf, l.wf];
            let plans = if *shared { &both[..] } else { &both[..1] };
            let kind = step_or_phase(level);
            out.push(
                member_with(
                    &self.pool, self.w, self.g, "public", STEP, kind, level, plans,
                )
                .await,
            );
        }
        out
    }

    /// The definer's answer to `agent`, with its text, rolled back: `Ok(true)`
    /// is a new link.
    async fn asks(&self, agent: Uuid, client: Option<Uuid>, call: &Raw) -> Result<bool, DbError> {
        let viewer = Viewer::resolve(&self.pool, agent).await.expect("resolve");
        let mut tx = self.scoped.begin_as(&viewer).await.expect("begin_as");
        sqlx::query_scalar(
            "SELECT out_created FROM public.epigraph_add_plan_claim_link($1, $2, $3, $4, $5, \
                 gen_random_uuid(), now(), NULL, NULL, NULL, $6, gen_random_uuid(), false)",
        )
        .bind(call.workflow)
        .bind(call.source)
        .bind(call.target)
        .bind(call.relationship)
        .bind(&call.properties)
        .bind(client)
        .fetch_one(&mut *tx)
        .await
        .map_err(DbError::from)
    }

    /// The order is refused by its own text, which says `why`.
    async fn no_order(&self, l: &Later, call: &Raw, why: &str, what: &str) {
        let refused = self
            .asks(l.v, None, call)
            .await
            .expect_err(&format!("{what}: not that plan's order"));
        assert!(refused.is_plan_order_refusal(), "{what}: {refused}");
        assert!(refused.is_source_claim_link_refusal(), "{what}: {refused}");
        assert!(refused.to_string().contains(why), "{what}: {refused}");
    }

    async fn orders(&self, l: &Later, call: &Raw, what: &str) {
        let got = self.asks(l.v, None, call).await;
        assert!(matches!(got, Ok(true)), "{what}: {got:?}");
    }
}

const NOT_ITS_ORDER: &str = "does not lead from this one to that one";

/// Between two claims a live generation of their team executes, another team's
/// generation states only the order that generation has along its own chain,
/// next to each other or further apart, steps and phases alike. A writer of the
/// claims' team and the admin arm state any.
#[sqlx::test(migrations = "../../migrations")]
async fn an_order_between_a_live_generations_claims_is_that_generations(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    for (relationship, level) in ORDER_CASES {
        // The first team runs `[a, x, y, b]` and, unlinked to it, `[c]`.
        let chain = w
            .chain_of(&l, level, &[true, false, false, true, true])
            .await;
        let (a, b, c) = (chain[0], chain[3], chain[4]);
        for pair in chain[..4].windows(2) {
            w.seed_link(pair[0], pair[1], relationship, None).await;
        }
        let before = w.written().await;
        for (what, source, target) in [
            ("its last before its first", b, a),
            ("an unlinked one before its first", c, a),
            ("an unlinked one after its last", b, c),
            ("an unlinked one after its first", a, c),
        ] {
            let what = format!("{relationship}: {what}");
            let call = l.call(source, target, relationship);
            w.no_order(&l, &call, NOT_ITS_ORDER, &what).await;
            for (agent, client) in [(l.both, None), (w.z, Some(w.z_client))] {
                let got = w.asks(agent, client, &call).await;
                assert!(matches!(got, Ok(true)), "{what}: {got:?}");
            }
        }
        assert_eq!(w.written().await, before, "{relationship}: nothing written");
        w.orders(
            &l,
            &l.call(a, b, relationship),
            "what its chain implies, further apart",
        )
        .await;

        // A chain that runs in a circle ends the search, found or not.
        w.seed_link(b, a, relationship, None).await;
        w.orders(&l, &l.call(a, b, relationship), "round the circle")
            .await;
        w.no_order(
            &l,
            &l.call(a, c, relationship),
            NOT_ITS_ORDER,
            "beside a circle",
        )
        .await;
    }
}

/// Only what that generation runs now makes its order: a link withdrawn,
/// private, of another relationship or never decided does not lead anywhere, nor
/// does one through a claim it no longer executes. A generation that is retired,
/// or runs one of the two alone, orders nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn that_order_is_read_from_live_public_links_of_a_live_plan(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    for (relationship, level) in ORDER_CASES {
        let chain = w.chain_of(&l, level, &[true, false, true]).await;
        let (a, x, b) = (chain[0], chain[1], chain[2]);
        w.seed_link(a, x, relationship, None).await;
        let edge = w.seed_link(x, b, relationship, None).await;
        let ahead = l.call(a, b, relationship);
        let back = l.call(b, a, relationship);
        w.orders(&l, &ahead, "PREMISE").await;
        w.no_order(&l, &back, NOT_ITS_ORDER, "PREMISE").await;

        let withdrawn = "valid_to = now() - interval '1 minute'";
        let other = if level == 2 {
            "relationship = 'phase_follows'"
        } else {
            "relationship = 'step_follows'"
        };
        let private = format!("visibility = 'group', owner_group_id = '{}'", w.g);
        for change in [withdrawn, other, &private] {
            let restore = format!(
                "valid_to = NULL, relationship = '{relationship}', visibility = 'public', \
                 owner_group_id = '{}'",
                w.g
            );
            w.harness(&format!("UPDATE edges SET {change} WHERE id = '{edge}'"))
                .await;
            w.no_order(&l, &ahead, NOT_ITS_ORDER, change).await;
            w.no_order(&l, &back, NOT_ITS_ORDER, change).await;
            w.harness(&format!("UPDATE edges SET {restore} WHERE id = '{edge}'"))
                .await;
            w.orders(&l, &ahead, "restored").await;
        }

        // A link still a candidate, in the committed one's place.
        w.harness(&format!("DELETE FROM edges WHERE id = '{edge}'"))
            .await;
        w.harness(&format!(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state) \
             VALUES ('{x}', 'claim', '{b}', 'claim', '{relationship}', 'candidate')"
        ))
        .await;
        w.no_order(&l, &ahead, NOT_ITS_ORDER, "a candidate").await;
        w.harness(&format!(
            "DELETE FROM edges WHERE source_id = '{x}' AND target_id = '{b}'"
        ))
        .await;
        w.seed_link(x, b, relationship, None).await;

        // The first team's plan without the middle, then without one end.
        let leaves = |claim: Uuid, set: &'static str| {
            let sql = format!(
                "UPDATE edges SET valid_to = {set} WHERE target_id = '{claim}' \
                    AND source_id = '{}' AND relationship = 'executes'",
                w.wf
            );
            let w = &w;
            async move { w.harness(&sql).await }
        };
        leaves(x, "now() - interval '1 minute'").await;
        w.no_order(&l, &ahead, NOT_ITS_ORDER, "the middle is gone")
            .await;
        leaves(x, "NULL").await;
        // Nor does that generation run a claim it only refers to.
        for (from, to) in [("executes", "relates_to"), ("relates_to", "executes")] {
            w.harness(&format!(
                "UPDATE edges SET relationship = '{to}' WHERE target_id = '{x}' \
                    AND source_id = '{}' AND relationship = '{from}'",
                w.wf
            ))
            .await;
            if to == "relates_to" {
                w.no_order(&l, &ahead, NOT_ITS_ORDER, "the middle is not run")
                    .await;
            }
        }
        w.orders(&l, &ahead, "run again").await;
        for end in [a, b] {
            leaves(end, "now() - interval '1 minute'").await;
            w.orders(&l, &back, "it runs one of the two alone").await;
            leaves(end, "NULL").await;
        }
        w.no_order(&l, &back, NOT_ITS_ORDER, "both again").await;

        // Every live generation of that team is asked, not one of them.
        let first = plan(&w.pool, "m523-other-order", w.g, w.w).await;
        let second = Uuid::from_u128(u128::MAX - u128::try_from(level).expect("a level"));
        w.harness(&format!(
            "UPDATE workflows SET id = '{second}' WHERE id = '{first}'"
        ))
        .await;
        for claim in [a, b] {
            executes(&w.pool, second, claim, level).await;
        }
        w.harness(&format!(
            "UPDATE workflows SET canonical_name = 'm482-plan', generation = 7 + {level} \
              WHERE id = '{second}'"
        ))
        .await;
        // Asked in id order, so the one without the order comes last.
        assert!(second > w.wf, "PREMISE");
        w.no_order(&l, &ahead, NOT_ITS_ORDER, "one generation without it")
            .await;
        for wf in [second, w.wf] {
            w.harness(&format!(
                "UPDATE workflows SET retired_at = now() WHERE id = '{wf}'"
            ))
            .await;
            if wf == second {
                w.orders(&l, &ahead, "the other one is retired").await;
            }
        }
        w.orders(&l, &back, "no live generation runs them").await;
        w.harness(&format!(
            "UPDATE workflows SET retired_at = NULL WHERE id = '{}'",
            w.wf
        ))
        .await;
    }
}

const NOT_NESTED: &str = "does not have that one under this one";

/// Another team's live generation of the plan's name is asked as the claims' own
/// team's is, whoever owns the claims. A retired one and the generations of the
/// team that writes are not.
#[sqlx::test(migrations = "../../migrations")]
async fn an_order_is_also_another_teams_live_generations_of_the_name(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let row = |set: String| {
        let (w, wf) = (&w, w.wf);
        async move {
            w.harness(&format!("UPDATE workflows SET {set} WHERE id = '{wf}'"))
                .await;
        }
    };
    for (relationship, level) in ORDER_CASES {
        let kind = step_or_phase(level);
        let chain = w.chain_of(&l, level, &[true, false]).await;
        let (first, middle) = (chain[0], chain[1]);
        // The admin's group owns it; it has no plan of its own.
        let last = member_with(
            &w.pool,
            w.z,
            w.z_g,
            "public",
            STEP,
            kind,
            level,
            &[w.wf, l.wf],
        )
        .await;
        w.seed_link(first, middle, relationship, None).await;
        w.seed_link(middle, last, relationship, None).await;
        let (ahead, back) = (
            l.call(first, last, relationship),
            l.call(last, first, relationship),
        );
        w.orders(&l, &ahead, "its own order").await;
        w.no_order(&l, &back, NOT_ITS_ORDER, "of the same name")
            .await;
        let admin = w.asks(w.z, Some(w.z_client), &back).await;
        assert!(matches!(admin, Ok(true)), "the admin arm: {admin:?}");

        for (set, restore) in [
            (
                "retired_at = now()".to_string(),
                "retired_at = NULL".to_string(),
            ),
            (
                format!("owner_group_id = '{}'", l.h),
                format!("owner_group_id = '{}'", w.g),
            ),
        ] {
            let what = set.clone();
            row(set).await;
            w.orders(&l, &back, &what).await;
            row(restore).await;
        }
        w.no_order(&l, &back, NOT_ITS_ORDER, "restored").await;
    }
}

/// Between two claims a protected generation runs, a new nesting takes the
/// source claim's team or an admin too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_nesting_between_a_live_generations_claims_is_that_generations(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let phase = w.chain_of(&l, 1, &[true]).await[0];
    let step = w.chain_of(&l, 2, &[true]).await[0];
    // The step is under another phase of that plan already.
    w.seed_link(w.phase, step, "decomposes_to", None).await;
    let call = l.call(phase, step, "decomposes_to");
    w.no_order(&l, &call, NOT_NESTED, "a reused step under a reused phase")
        .await;
    for (agent, client) in [(l.both, None), (w.z, Some(w.z_client))] {
        let got = w.asks(agent, client, &call).await;
        assert!(matches!(got, Ok(true)), "{got:?}");
    }
    w.orders(
        &l,
        &l.call(phase, l.my_step, "decomposes_to"),
        "a step of its own",
    )
    .await;

    // No protected generation runs both: the plan nests it.
    w.harness(&format!(
        "UPDATE workflows SET retired_at = now() WHERE id = '{}'",
        w.wf
    ))
    .await;
    w.orders(&l, &call, "no live generation runs them").await;
}

/// The search ends at its bounds in seconds, and a plan past them is refused to
/// a caller without the authority by a text that says so, never let through.
#[sqlx::test(migrations = "../../migrations")]
async fn an_order_too_long_to_follow_is_refused_and_not_waited_for(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let chain = w.chain_of(&l, 2, &[true, false, true]).await;
    let (a, x, b) = (chain[0], chain[1], chain[2]);
    w.seed_link(a, x, "step_follows", None).await;
    w.seed_link(x, b, "step_follows", None).await;
    let ahead = l.call(a, b, "step_follows");
    w.orders(&l, &ahead, "PREMISE: a short chain").await;
    // Bulk rows, without the per-row triggers.
    let bulk = |sql: String| {
        let w = &w;
        async move {
            w.harness(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; {sql}; COMMIT;"
            ))
            .await;
        }
    };
    let started = std::time::Instant::now();
    let members =
        "INSERT INTO edges (visibility, owner_group_id, source_id, source_type, target_id, \
                            target_type, relationship)";
    let g = w.g;
    for (what, sql) in [
        (
            "a plan of too many claims",
            format!(
                "{members} SELECT 'public', '{g}', '{}', 'workflow', gen_random_uuid(), 'claim', \
                        'executes' FROM generate_series(1, 5001)",
                w.wf
            ),
        ),
        (
            "too many links between its claims",
            // 5,041 links among 72 claims, each made up.
            format!(
                "CREATE TEMP TABLE m ON COMMIT DROP AS \
                     SELECT gen_random_uuid() AS id FROM generate_series(1, 72); \
                 {members} SELECT 'public', '{g}', '{}', 'workflow', id, 'claim', 'executes' FROM m; \
                 {members} SELECT 'public', '{g}', p.id, 'claim', q.id, 'claim', 'step_follows' \
                   FROM m p, m q WHERE p.id <> q.id",
                w.wf
            ),
        ),
        (
            "too many rows out of one claim",
            format!(
                "{members} SELECT 'public', '{g}', '{a}', 'claim', gen_random_uuid(), 'claim', \
                        'step_follows' FROM generate_series(1, 100001)"
            ),
        ),
    ] {
        bulk(sql).await;
        let before = w.written().await;
        w.no_order(&l, &ahead, "too large to look for an order in", what)
            .await;
        w.raw_as(l.v, None, ahead.clone())
            .await
            .expect_err("refused, and nothing written");
        assert_eq!(w.written().await, before, "{what}");
        let got = w.asks(l.both, None, &ahead).await;
        assert!(matches!(got, Ok(true)), "{what}, its team: {got:?}");
        bulk(format!(
            "DELETE FROM edges e WHERE (e.source_type = 'claim' OR e.source_id = '{}') \
                AND NOT EXISTS (SELECT 1 FROM claims c WHERE c.id = e.target_id)",
            w.wf
        ))
        .await;
        w.orders(&l, &ahead, "short again").await;
    }
    // Generous: the point is that it does not run for minutes.
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(90), "{took:?}");
}

/// The first team's order in flight does not open the reverse: where its live
/// generation runs both claims, the later one is refused before, during and
/// after.
#[sqlx::test(migrations = "../../migrations")]
async fn an_order_in_flight_does_not_open_its_reverse(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let back = l.call(w.two, w.one, "step_follows");
    w.no_order(&l, &back, NOT_ITS_ORDER, "before").await;
    let viewer = Viewer::resolve(&w.pool, w.w).await.expect("resolve");
    let mut first = w.scoped.begin_as(&viewer).await.expect("begin_as");
    EdgeRepository::create_if_absent_including_retracted_signed_conn(
        &mut first,
        None,
        w.one,
        "claim",
        w.two,
        "claim",
        "step_follows",
        None,
        None,
        None,
    )
    .await
    .expect("the first team's order");
    w.no_order(&l, &back, NOT_ITS_ORDER, "in flight").await;
    first.commit().await.expect("commit");
    w.no_order(&l, &back, NOT_ITS_ORDER, "after").await;
    w.orders(
        &l,
        &l.call(w.two, l.my_step, "step_follows"),
        "PREMISE: its own step after it",
    )
    .await;
}

/// The database asks the link's own admin arm of the client record itself: it
/// is the caller's, active, and grants `claims:admin`. A writer of the
/// generation's team that names any other client is refused, however the
/// session was let in.
#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_arm_for_a_link_reads_the_callers_own_live_grant(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let call = l.call(w.one, l.my_step, "supports");
    let granted = client(&w.pool, l.v, &["claims:admin"]).await;
    let bare = client(&w.pool, l.v, &["claims:write", "edges:write"]).await;
    let got = w.asks(l.v, Some(granted), &call).await;
    assert!(matches!(got, Ok(true)), "PREMISE: {got:?}");
    for (what, client) in [
        ("no client", None),
        ("a client of nobody", Some(Uuid::new_v4())),
        ("another agent's live grant", Some(w.z_client)),
        ("a client without the grant", Some(bare)),
    ] {
        assert_eq!(w.raw_as(l.v, client, call.clone()).await, lnk01(), "{what}");
    }
    for status in ["pending", "suspended", "revoked"] {
        w.harness(&format!(
            "UPDATE oauth_clients SET status = '{status}' WHERE id = '{granted}'"
        ))
        .await;
        assert_eq!(
            w.raw_as(l.v, Some(granted), call.clone()).await,
            lnk01(),
            "a {status} client"
        );
    }
    assert_eq!(w.written().await, (0, 0), "nothing written");
}

/// Writing for the source's team takes a writer of it: a reader is none, even
/// on a session stamped for the team. With agent scopes armed, an agent's scope
/// must reach both that team and the generation's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_source_teams_writer_holds_the_role_and_the_scope(pool: PgPool) {
    let w = world(pool).await;
    let l = later(&w).await;
    let (reader, _) = fixture::seed_human_operator(&w.pool, "m523-reader").await;
    fixture::verb_team_group_add(&w.pool, l.h, reader, "writer").await;
    fixture::verb_team_group_add(&w.pool, w.g, reader, "reader").await;
    let supports = |agent: Uuid| {
        let (w, l) = (&w, &l);
        async move {
            let viewer = Viewer::resolve(&w.pool, agent).await.expect("resolve");
            let mut tx = w.scoped.begin_as(&viewer).await.expect("begin_as");
            sqlx::query(
                "SELECT set_config('epigraph.writable_group_ids', \
                        array_to_string(public.epigraph_writable_groups() || $1, ','), true)",
            )
            .bind(w.g)
            .execute(&mut *tx)
            .await
            .expect("stamped for the source's team");
            sqlx::query_scalar::<_, bool>(
                "SELECT out_created FROM public.epigraph_add_plan_claim_link($1, $2, $3, \
                     'supports', '{}'::jsonb, gen_random_uuid(), now(), NULL, NULL, NULL, NULL, \
                     NULL, false)",
            )
            .bind(l.wf)
            .bind(w.one)
            .bind(l.my_step)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| code(DbError::from(e)))
        }
    };
    assert_eq!(supports(l.both).await, Ok(true), "PREMISE: a writer");
    assert_eq!(supports(reader).await, lnk01(), "a reader of that team");

    // An operated agent seated in both teams, scoped to the later one alone.
    let (operator, operator_g) = fixture::seed_human_operator(&w.pool, "m523-operator").await;
    let (agent, _) = fixture::seed_agent_with_group(&w.pool, "m523-agent").await;
    w.harness(&format!(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) \
         VALUES ('{agent}', '{operator}', '{operator_g}')"
    ))
    .await;
    for group in [w.g, l.h] {
        fixture::verb_team_group_add(&w.pool, group, operator, "writer").await;
        fixture::verb_team_group_add(&w.pool, group, agent, "writer").await;
    }
    assert_eq!(supports(agent).await, Ok(true), "PREMISE: scopes are off");
    // The scope check, answering for one of the two teams at a time.
    for (group, what) in [(w.g, "the source's team"), (l.h, "the generation's")] {
        w.harness(&format!(
            "CREATE OR REPLACE FUNCTION public.epigraph_require_agent_scope(p_agent uuid, \
                 p_group uuid, p_class text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN \
                 IF p_group = '{group}' THEN RAISE EXCEPTION 'AGS01: out of scope' \
                     USING ERRCODE = '42501'; END IF; END $$"
        ))
        .await;
        assert_eq!(
            supports(agent).await,
            Err(("AGS01".into(), "42501".into())),
            "the scope does not reach {what}"
        );
    }
}
