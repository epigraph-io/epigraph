//! Every path that retires a claim deletes its `claim_embeddings` rows in the
//! retiring statement (backlogs a05fa2ba, 19eebcc5).
//!
//! Migration 420 refuses the COMMIT of a transaction that leaves a non-current
//! claim with a per-space vector. So a path without the delete does not leak a
//! vector: it fails, for every claim that has one. Each case below therefore
//! commits the retirement and then reads the claim back.
//!
//! The seal's delete is pinned by `seal_side_channels.rs`.

mod viewer_fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{
    ClaimRepository, ClaimVectorRepository, ConsolidateMode, SupersedeActor, SupersedeTool,
};
use sqlx::PgPool;
use uuid::Uuid;

const SMALL: Uuid = uuid::uuid!("0d01ec9b-2228-46e1-a944-7325d8df81e0");
const LARGE: Uuid = uuid::uuid!("3735b46e-f842-40d4-812a-5d3608054344");

/// A current claim of `group` with a vector in two spaces.
async fn embedded_claim(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let claim = viewer_fixture::seed_group_claim(pool, agent, group, content).await;
    for (space, dim) in [(SMALL, 1536), (LARGE, 3072)] {
        let vector = format!("[{}]", vec!["0.5"; dim].join(","));
        assert!(
            ClaimVectorRepository::store_if_missing(pool, claim, space, content, &vector)
                .await
                .expect("store")
        );
        assert!(
            !ClaimVectorRepository::store_if_missing(pool, claim, space, content, &vector)
                .await
                .expect("store again"),
            "a second store changes nothing"
        );
    }
    claim
}

const STATE: &str =
    "SELECT is_current, (SELECT count(*) FROM claim_embeddings v WHERE v.claim_id = c.id) \
       FROM claims c WHERE id = $1";

/// (is_current, per-space vectors) of `claim`.
async fn state(pool: &PgPool, claim: Uuid) -> (bool, i64) {
    sqlx::query_as(STATE)
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read claim")
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_retirement_path_deletes_the_claims_vectors(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-retire").await;
    // Never retired: its vectors must survive every case.
    let kept = embedded_claim(&pool, agent, group, "the kept claim").await;

    let mut failures = Vec::new();
    for case in [
        "supersede",
        "evolve_step",
        "deprecate_claim",
        "deprecate_claim_if_current",
        "retire_for_workflow_deprecation",
        "mark_duplicate",
        "consolidate merge",
        "retract",
    ] {
        let claim = embedded_claim(&pool, agent, group, &format!("retired by {case}")).await;
        let id = ClaimId::from_uuid(claim);
        let new_content = format!("successor of {case}");
        let result: Result<(), String> = match case {
            "supersede" => ClaimRepository::supersede(
                &pool,
                id,
                &new_content,
                TruthValue::new(0.6).expect("truth"),
                "test",
                SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
            )
            .await
            .map(drop)
            .map_err(|e| e.to_string()),
            "evolve_step" => {
                ClaimRepository::evolve_step(&pool, id, &new_content, "supersedes", None, 2, agent)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            }
            "deprecate_claim" => ClaimRepository::deprecate_claim(&pool, id)
                .await
                .map(drop)
                .map_err(|e| e.to_string()),
            "deprecate_claim_if_current" => ClaimRepository::deprecate_claim_if_current(&pool, id)
                .await
                .map(drop)
                .map_err(|e| e.to_string()),
            "retire_for_workflow_deprecation" => {
                ClaimRepository::retire_for_workflow_deprecation(&pool, id)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            }
            "mark_duplicate" => {
                ClaimRepository::mark_duplicate(&pool, id, ClaimId::from_uuid(kept))
                    .await
                    .map_err(|e| e.to_string())
            }
            "consolidate merge" => {
                let other = embedded_claim(&pool, agent, group, "the other source").await;
                let r = ClaimRepository::consolidate(
                    &pool,
                    &[claim, other],
                    &new_content,
                    0.6,
                    ConsolidateMode::Merge,
                    "test",
                    agent,
                )
                .await
                .map(drop)
                .map_err(|e| e.to_string());
                if r.is_ok() {
                    assert_eq!(state(&pool, other).await, (false, 0), "the other source");
                }
                r
            }
            "retract" => {
                // The act records the session's principal as `retired_by`.
                let mut tx = pool.begin().await.expect("begin");
                sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
                    .bind(agent.to_string())
                    .execute(&mut *tx)
                    .await
                    .expect("stamp");
                match ClaimRepository::retract_act_conn(
                    &mut tx,
                    None,
                    id,
                    ClaimId::from_uuid(kept),
                    "retract_claim",
                    "test",
                )
                .await
                {
                    Ok(_) => tx.commit().await.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            other => unreachable!("{other}"),
        };
        if let Err(e) = result {
            failures.push(format!("{case}: {e}"));
            continue;
        }
        let after = state(&pool, claim).await;
        if after != (false, 0) {
            failures.push(format!("{case}: (is_current, vectors) = {after:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(state(&pool, kept).await, (true, 2), "the kept claim");
}

/// The same delete under row security: the application role, stamped as a
/// member of the claim's group, retires an embedded claim and its vectors go.
/// A session of another group neither retires it nor drops its vectors.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_retires_an_embedded_claim_of_its_own_group_only(pool: PgPool) {
    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (member, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-app-in").await;
    let (outsider, other) = viewer_fixture::seed_agent_with_group(&pool, "emb-app-out").await;
    let claim = embedded_claim(&pool, member, group, "retired by the application").await;

    let retire = |principal: Uuid, writes: Uuid| {
        viewer_fixture::as_role(&pool, "epigraph_app", move |mut conn| async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            sqlx::query(
                "SELECT set_config('epigraph.principal_id', $1, true), \
                        set_config('epigraph.group_ids', $2, true), \
                        set_config('epigraph.writable_group_ids', $2, true)",
            )
            .bind(principal.to_string())
            .bind(writes.to_string())
            .execute(&mut *tx)
            .await
            .expect("stamp");
            let retired =
                ClaimRepository::deprecate_claim(&mut *tx, ClaimId::from_uuid(claim)).await;
            let ended = if retired.is_ok() {
                tx.commit().await
            } else {
                tx.rollback().await
            };
            (conn, (retired, ended))
        })
    };

    let (retired, _) = retire(outsider, other).await;
    assert!(!matches!(retired, Ok(1..)), "outsider: {retired:?}");
    assert_eq!(state(&pool, claim).await, (true, 2), "nothing changed");

    let (retired, ended) = retire(member, group).await;
    assert_eq!(retired.expect("retire"), 1);
    ended.expect("commit");
    assert_eq!(state(&pool, claim).await, (false, 0));
}

/// Every other act as the application role, stamped as a group member: row
/// security hides none of the vectors from the delete.
#[sqlx::test(migrations = "../../migrations")]
async fn every_other_path_retires_an_embedded_claim_as_the_application_role(pool: PgPool) {
    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-app-all").await;
    let kept = embedded_claim(&pool, agent, group, "the kept claim").await;
    let mut failures = Vec::new();
    for case in [
        "supersede",
        "evolve_step",
        "deprecate_claim_if_current",
        "retire_for_workflow_deprecation",
        "mark_duplicate",
        "consolidate merge",
        "retract",
    ] {
        let claim = embedded_claim(&pool, agent, group, &format!("retired by {case}")).await;
        let other = embedded_claim(&pool, agent, group, &format!("other of {case}")).await;
        let result: Result<(), String> =
            viewer_fixture::as_role(&pool, "epigraph_app", move |mut conn| async move {
                // Opened through sqlx, as every caller of these acts opens it:
                // an act takes savepoints, and sqlx nests one only in a
                // transaction it opened itself.
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                sqlx::query(
                    "SELECT set_config('epigraph.principal_id', $1, true), \
                            set_config('epigraph.group_ids', $2, true), \
                            set_config('epigraph.writable_group_ids', $2, true)",
                )
                .bind(agent.to_string())
                .bind(group.to_string())
                .execute(&mut *tx)
                .await
                .expect("stamp");
                let id = ClaimId::from_uuid(claim);
                let into = ClaimId::from_uuid(kept);
                let text = format!("successor of {case}");
                let act = match case {
                    "supersede" => ClaimRepository::supersede_act_conn(
                        &mut tx,
                        None,
                        id,
                        &text,
                        TruthValue::new(0.6).expect("truth"),
                        "test",
                        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
                    )
                    .await
                    .map(drop),
                    "evolve_step" => ClaimRepository::evolve_step_conn(
                        &mut tx,
                        None,
                        id,
                        &text,
                        "supersedes",
                        None,
                        2,
                        agent,
                    )
                    .await
                    .map(drop),
                    "deprecate_claim_if_current" => {
                        ClaimRepository::deprecate_claim_if_current(&mut *tx, id)
                            .await
                            .map(drop)
                    }
                    "retire_for_workflow_deprecation" => {
                        ClaimRepository::retire_for_workflow_deprecation(&mut *tx, id)
                            .await
                            .map(drop)
                    }
                    "mark_duplicate" => {
                        ClaimRepository::mark_duplicate_act_conn(&mut tx, id, into).await
                    }
                    "consolidate merge" => ClaimRepository::consolidate_act_conn(
                        &mut tx,
                        None,
                        &[claim, other],
                        &text,
                        0.6,
                        ConsolidateMode::Merge,
                        "test",
                        agent,
                    )
                    .await
                    .map(drop),
                    "retract" => ClaimRepository::retract_act_conn(
                        &mut tx,
                        None,
                        id,
                        into,
                        "retract_claim",
                        "test",
                    )
                    .await
                    .map(drop),
                    other => unreachable!("{other}"),
                };
                let result = match act {
                    Ok(()) => tx.commit().await.map_err(|e| format!("commit: {e}")),
                    Err(e) => {
                        tx.rollback().await.expect("rollback");
                        Err(format!("act: {e}"))
                    }
                };
                (conn, result)
            })
            .await;
        let after = state(&pool, claim).await;
        if result.is_err() || after != (false, 0) {
            failures.push(format!(
                "{case}: {result:?}, (is_current, vectors) = {after:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(state(&pool, kept).await, (true, 2), "the kept claim");
}

/// A supersede the database refuses at its LAST statement, the act's `AUTHORED`
/// edge, retires nothing once its transaction is rolled back: the claim is
/// current with both vectors and has no successor, with an unsigned act and an
/// attested one. The act is named to an agent the session is not, which the
/// authored source guard refuses (`AUT02`).
///
/// The read inside the transaction is the control: at the refusal the claim WAS
/// already retired and its vectors deleted, so the rollback is what restores it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_supersede_leaves_the_claim_current_with_its_vectors(pool: PgPool) {
    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-refused").await;
    let (other, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-refused-other").await;
    for signed in [false, true] {
        let text = format!("restated for another agent, signed = {signed}");
        let claim = embedded_claim(&pool, agent, group, &format!("kept, signed = {signed}")).await;
        let successor = text.clone();
        let (refused, inside) =
            viewer_fixture::as_role(&pool, "epigraph_app", move |mut conn| async move {
                let signer = epigraph_crypto::AgentSigner::generate();
                let key = signed.then_some(EdgeSigningKey {
                    signer: &signer,
                    signer_id: agent,
                });
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                sqlx::query(
                    "SELECT set_config('epigraph.principal_id', $1, true), \
                            set_config('epigraph.group_ids', $2, true), \
                            set_config('epigraph.writable_group_ids', $2, true)",
                )
                .bind(agent.to_string())
                .bind(group.to_string())
                .execute(&mut *tx)
                .await
                .expect("stamp");
                let refused = ClaimRepository::supersede_act_conn(
                    &mut tx,
                    key,
                    ClaimId::from_uuid(claim),
                    &successor,
                    TruthValue::new(0.6).expect("truth"),
                    "test",
                    SupersedeActor::new(other, SupersedeTool::SupersedeClaim),
                )
                .await;
                let inside: (bool, i64) = sqlx::query_as(STATE)
                    .bind(claim)
                    .fetch_one(&mut *tx)
                    .await
                    .expect("the refusal left the transaction readable");
                tx.rollback().await.expect("rollback");
                (conn, (refused, inside))
            })
            .await;
        assert!(
            matches!(&refused, Err(epigraph_db::DbError::Refused { message, .. })
                     if message.starts_with("AUT02: ")),
            "signed = {signed}: {refused:?}"
        );
        assert_eq!(inside, (false, 0), "signed = {signed}: at the refusal");
        assert_eq!(
            state(&pool, claim).await,
            (true, 2),
            "signed = {signed}: after the rollback"
        );
        let successors: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
            .bind(&text)
            .fetch_one(&pool)
            .await
            .expect("count successors");
        assert_eq!(successors, 0, "signed = {signed}: no successor");
    }
}

/// Returns once a session of this database waits for a lock.
async fn until_a_session_waits(pool: &PgPool) {
    for _ in 0..500 {
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waits {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no session waited for a lock within 10 s");
}

fn small_vector() -> String {
    format!("[{}]", vec!["0.5"; 1536].join(","))
}

/// A vector committed while the retirement waits for the claim is deleted by
/// it, instead of failing the retirement's COMMIT.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retirement_that_waited_for_a_vector_store_deletes_that_vector(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-race").await;
    for case in [
        "deprecate_claim",
        "deprecate_claim_if_current",
        "retire_for_workflow_deprecation",
        "supersede",
    ] {
        let claim = viewer_fixture::seed_group_claim(&pool, agent, group, case).await;
        let mut store = pool.begin().await.expect("begin");
        assert!(ClaimVectorRepository::store_if_missing(
            &mut *store,
            claim,
            SMALL,
            case,
            &small_vector()
        )
        .await
        .expect("store"));
        let retiring = tokio::spawn({
            let pool = pool.clone();
            async move {
                let id = ClaimId::from_uuid(claim);
                match case {
                    "deprecate_claim" => {
                        ClaimRepository::deprecate_claim(&pool, id).await.map(drop)
                    }
                    "deprecate_claim_if_current" => {
                        ClaimRepository::deprecate_claim_if_current(&pool, id)
                            .await
                            .map(drop)
                    }
                    "retire_for_workflow_deprecation" => {
                        ClaimRepository::retire_for_workflow_deprecation(&pool, id)
                            .await
                            .map(drop)
                    }
                    _ => ClaimRepository::supersede(
                        &pool,
                        id,
                        "the successor",
                        TruthValue::new(0.6).expect("truth"),
                        "test",
                        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
                    )
                    .await
                    .map(drop),
                }
            }
        });
        until_a_session_waits(&pool).await;
        store.commit().await.expect("commit the vector");
        retiring
            .await
            .expect("join")
            .unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(state(&pool, claim).await, (false, 0), "{case}");
    }
}

/// The other order: a store that waited for a retirement or a seal stores
/// nothing and reports that, instead of the row guard's refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_store_that_waited_for_a_retirement_or_a_seal_stores_nothing(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-race-2").await;
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) \
         VALUES ($1, 0, 'active')",
    )
    .bind(group)
    .execute(&pool)
    .await
    .expect("seed key epoch");
    for case in ["retire", "seal"] {
        let claim = viewer_fixture::seed_group_claim(&pool, agent, group, case).await;
        let mut first = pool.begin().await.expect("begin");
        if case == "retire" {
            ClaimRepository::deprecate_claim(&mut *first, ClaimId::from_uuid(claim))
                .await
                .expect("retire");
        } else {
            sqlx::query(
                "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                               encrypted_content) \
                 VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
            )
            .bind(claim)
            .bind(group)
            .execute(&mut *first)
            .await
            .expect("the ciphertext row");
            sqlx::query("UPDATE claims SET content = '[sealed:race]' WHERE id = $1")
                .bind(claim)
                .execute(&mut *first)
                .await
                .expect("blank the claim");
        }
        let storing = tokio::spawn({
            let pool = pool.clone();
            async move {
                ClaimVectorRepository::store_if_missing(&pool, claim, SMALL, case, &small_vector())
                    .await
            }
        });
        until_a_session_waits(&pool).await;
        first.commit().await.expect("commit");
        let stored = storing.await.expect("join");
        assert!(matches!(stored, Ok(false)), "{case}: {stored:?}");
        assert_eq!(state(&pool, claim).await.1, 0, "{case}");
    }
}
