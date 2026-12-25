//! Migration 482's plan link definer, `epigraph_add_plan_claim_link` (backlog
//! 63018764): a workflow edit's link between two of a plan's own claims where
//! the caller does not write the source claim's group. Called the way the
//! workflow tools call it
//! (`EdgeRepository::create_plan_claim_link_signed_conn`), or directly, on an
//! APPLICATION-ROLE transaction stamped from each principal, so the database's
//! own checks are what is measured, not the Rust gate in front of them:
//!
//! * both arms of the plan gate are admitted, and the link is public, owned by
//!   the SOURCE claim's group, signed, and audited once;
//! * a caller without live workflow authority is refused, nothing written;
//! * a pair outside the plan, and every other shape, is refused;
//! * another team's claim named in a plan of one's own opens no link from it;
//! * the link is written once, the generic writer still refuses it, and
//!   retiring it stays its owner's act.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::{EdgeSignatureRepository, EdgeSigningKey, PlanMemberAdminAct};
use epigraph_db::{DbError, EdgeRepository, ScopedPool, SessionGucMode, Viewer};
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

/// A claim of `group` with `labels`, in the plan of each of `plans`.
async fn member(
    pool: &PgPool,
    author: Uuid,
    group: Uuid,
    visibility: &str,
    labels: &[&str],
    plans: &[Uuid],
) -> Uuid {
    let id = Uuid::new_v4();
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, 'm482 plan claim ' || $1::text, $2, 0.7, $3, true, $4, $5, $6)",
    )
    .bind(id)
    .bind(id.as_bytes().repeat(2))
    .bind(author)
    .bind(visibility)
    .bind(group)
    .bind(&labels)
    .execute(pool)
    .await
    .expect("seed a claim");
    for wf in plans {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes', '{\"level\": 2}'::jsonb)",
        )
        .bind(wf)
        .bind(id)
        .execute(pool)
        .await
        .expect("seed an executes edge");
    }
    id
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
    let phase = member(&pool, w, g, "public", STEP, &[wf]).await;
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

/// The leading code of a refusal and its SQLSTATE (`LNK01` reaches the
/// repository's callers as a coded refusal).
fn code(e: DbError) -> (String, String) {
    if e.is_source_claim_link_refusal() {
        return ("LNK01".into(), "42501".into());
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
        let viewer = Viewer::resolve(&self.pool, self.z).await.expect("resolve");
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
        .bind(self.z_client)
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
        ("CORROBORATED", named(" CORROBORATED ")),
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
