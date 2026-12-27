//! Every path that retires a claim writes its typed retirement record
//! (migration 398's `retired_kind`, `retired_into`, `retired_at`,
//! `retired_by`) in the act, and every path that makes a retired claim current
//! again clears it (backlog de65d02f, supersede phase 2).
//!
//! Before this, only the retraction act wrote the record; a supersede, an
//! `evolve_step` supersession, a duplicate mark, a consolidation and a
//! deprecation retired the row with all four columns NULL, so no reader could
//! tell which relation a retirement asserts without reconstructing it from
//! edges.
//!
//! The kinds, one per writer:
//!
//! | writer | `retired_kind` | `retired_into` |
//! |---|---|---|
//! | `supersede_act_conn`, `evolve_step_conn` (`supersedes`) | `revision` | the successor |
//! | `mark_duplicate_act_attributed_conn` | `identity` | the canonical |
//! | `consolidate_act_conn` (merge) | `merge` | the merged claim |
//! | `deprecate_claim*`, `retire_for_workflow_deprecation` | `withdrawal` | NULL |
//!
//! Who and when: on an APPLICATION session migration 398's guard stamps
//! `retired_by` (the session principal) and `retired_at`; a privileged
//! session skips the guard, so the act supplies the actor it was told (the
//! custodian, the operator, the marking agent).
//!
//! The application arms run as `epigraph_app` under `SET SESSION
//! AUTHORIZATION`, stamped as `ScopedPool` stamps a request, on PRIVATE group
//! claims, so 398's pointer guard (FA04) is exercised on every `retired_into`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::ClaimId;
use epigraph_db::{
    ClaimRepository, ClaimWithdrawalRepository, ConsolidateMode, DuplicateProvenance,
    NewClaimWithdrawal, ReviveOutcome, SupersedeActor, SupersedeCause, SupersedeTool,
};
use sqlx::PgPool;
use uuid::Uuid;

/// `(retired_kind, retired_into, retired_by, retired_at IS NOT NULL, is_current)`.
type Record = (Option<String>, Option<Uuid>, Option<Uuid>, bool, bool);

async fn record(pool: &PgPool, claim: Uuid) -> Record {
    sqlx::query_as(
        "SELECT retired_kind, retired_into, retired_by, retired_at IS NOT NULL, is_current \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim's record")
}

/// A current claim with no record: what every reopen must leave.
const CLEARED: Record = (None, None, None, false, true);

/// Run `f` on an `epigraph_app` connection stamped as `principal`, with
/// `groups` readable AND writable, then unstamp.
async fn as_app<F, Fut, T>(pool: &PgPool, principal: Uuid, groups: &[Uuid], f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    let set = groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(principal.to_string())
        .bind(&set)
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let (mut conn, out) = f(conn).await;
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("unstamp");
        (conn, out)
    })
    .await
}

/// A writer agent with its own group, and a private claim of that group.
async fn writer_and_claim(pool: &PgPool, label: &str) -> (Uuid, Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    let claim = fixture::seed_group_claim(pool, agent, group, &format!("{label}: a claim")).await;
    (agent, group, claim)
}

/// The supersede act on an application session: the predecessor is a
/// `revision` into the successor, by the session principal, at a time.
/// Red before: all four columns NULL.
#[sqlx::test(migrations = "../../migrations")]
async fn supersede_on_an_app_session_records_a_revision_into_the_successor(pool: PgPool) {
    let (agent, group, old) = writer_and_claim(&pool, "k13-supersede-app").await;
    let new = as_app(&pool, agent, &[group], |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let r = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "k13: the restatement",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "k13 probe",
            SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the supersede act lands on a private claim the session writes");
        tx.commit().await.expect("commit");
        (conn, r.0)
    })
    .await;
    assert_eq!(
        record(&pool, old).await,
        (Some("revision".into()), Some(new), Some(agent), true, false),
        "the predecessor records a revision into its successor, by the stamped principal"
    );
    assert_eq!(
        record(&pool, new).await,
        CLEARED,
        "the successor is current and carries no record"
    );
}

/// The supersede act on a PRIVILEGED session (the custodial path's
/// connection): the guard does not stamp, so the act records the actor it
/// was told.
#[sqlx::test(migrations = "../../migrations")]
async fn supersede_on_a_privileged_session_records_the_named_actor(pool: PgPool) {
    let (author, _, old) = writer_and_claim(&pool, "k13-supersede-priv").await;
    let (custodian, _) = fixture::seed_agent_with_group(&pool, "k13-custodian").await;
    let mut tx = pool.begin().await.expect("begin");
    let (new, _) = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(old),
        "k13: the custodial restatement",
        epigraph_core::TruthValue::new(0.6).expect("truth"),
        "k13 probe",
        SupersedeActor::new(custodian, SupersedeTool::CustodialSupersede),
    )
    .await
    .expect("the privileged supersede lands");
    tx.commit().await.expect("commit");
    assert_ne!(author, custodian);
    assert_eq!(
        record(&pool, old).await,
        (
            Some("revision".into()),
            Some(new),
            Some(custodian),
            true,
            false
        ),
        "a privileged revision records the named actor"
    );
}

/// `is_current`, `truth_value`, `pignistic_prob`, `retired_kind`, and whether it
/// names the predecessor in `supersedes`.
type ClaimState = (bool, Option<f64>, Option<f64>, Option<String>, bool);

/// A cause is recorded and changes nothing else (migration 489): whichever is
/// given, or none, the act writes the same edges, the same successor and the
/// same retired row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cause_is_recorded_and_changes_nothing_else(pool: PgPool) {
    let mut outcomes = Vec::new();
    let causes = SupersedeCause::ALL.map(Some);
    for cause in causes.into_iter().chain([None]) {
        let label = format!("k489-{}", cause.map_or("none", SupersedeCause::as_str));
        let (agent, group, old) = writer_and_claim(&pool, &label).await;
        let mut actor = SupersedeActor::new(agent, SupersedeTool::SupersedeClaim);
        if let Some(cause) = cause {
            actor = actor.with_cause(cause);
        }
        let new = as_app(&pool, agent, &[group], |mut conn| async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let r = ClaimRepository::supersede_act_conn(
                &mut tx,
                None,
                ClaimId::from_uuid(old),
                "k489: the same new text",
                epigraph_core::TruthValue::new(0.6).expect("truth"),
                "k489 probe",
                actor,
            )
            .await
            .expect("supersede");
            tx.commit().await.expect("commit");
            (conn, r.0)
        })
        .await;
        let (column, edge): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT c.retired_cause, e.properties ->> 'kind' FROM claims c \
               JOIN edges e ON e.target_id = c.id AND e.relationship = 'supersedes' \
              WHERE c.id = $1",
        )
        .bind(old)
        .fetch_one(&pool)
        .await
        .expect("the predecessor and its edge");
        let want = cause.map(|c| c.as_str().to_string());
        assert_eq!((column, edge), (want.clone(), want), "{label}");
        // Everything else the act wrote, with ids and times left out.
        let edges: Vec<(String, bool, bool, serde_json::Value)> = sqlx::query_as(
            "SELECT relationship, source_id = $1, target_id = $2, \
                    (properties - 'kind') #- '{supersede_act}' \
               FROM edges WHERE source_id IN ($1, $2) OR target_id IN ($1, $2) ORDER BY 1, 2, 3",
        )
        .bind(new)
        .bind(old)
        .fetch_all(&pool)
        .await
        .expect("edges");
        assert!(!edges.is_empty(), "CALIBRATION: {label}");
        let claims: Vec<ClaimState> = sqlx::query_as(
            "SELECT is_current, truth_value, pignistic_prob, retired_kind, \
                    COALESCE(supersedes = $2, false) \
               FROM claims WHERE id IN ($1, $2) ORDER BY is_current",
        )
        .bind(new)
        .bind(old)
        .fetch_all(&pool)
        .await
        .expect("claims");
        let factors: i64 =
            sqlx::query_scalar("SELECT count(*) FROM factors WHERE variable_ids && ARRAY[$1, $2]")
                .bind(new)
                .bind(old)
                .fetch_one(&pool)
                .await
                .expect("factors");
        outcomes.push((label, format!("{edges:?} {claims:?} {factors}")));
    }
    assert_eq!(outcomes.len(), 4);
    for (label, outcome) in &outcomes[1..] {
        assert_eq!(outcome, &outcomes[0].1, "{label} against {}", outcomes[0].0);
    }
}

/// `evolve_step`'s `supersedes` arm on an application session: a revision
/// into the new step version. Its `revises` arm retires nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn evolve_step_supersedes_records_a_revision_and_revises_records_nothing(pool: PgPool) {
    let (agent, group, parent) = writer_and_claim(&pool, "k13-evolve").await;
    let (new, branch) = as_app(&pool, agent, &[group], |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let s = ClaimRepository::evolve_step_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(parent),
            "k13: the evolved step",
            "supersedes",
            Some("k13"),
            2,
            agent,
        )
        .await
        .expect("evolve(supersedes) lands");
        let b = ClaimRepository::evolve_step_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(s.new_claim_id),
            "k13: a branch of the evolved step",
            "revises",
            Some("k13"),
            2,
            agent,
        )
        .await
        .expect("evolve(revises) lands");
        tx.commit().await.expect("commit");
        (conn, (s.new_claim_id, b.new_claim_id))
    })
    .await;
    assert_eq!(
        record(&pool, parent).await,
        (Some("revision".into()), Some(new), Some(agent), true, false)
    );
    assert_eq!(
        record(&pool, new).await,
        CLEARED,
        "a revises branch retires nothing"
    );
    assert_eq!(record(&pool, branch).await, CLEARED);
}

/// A duplicate mark on an application session: an `identity` into the
/// canonical. The un-mark (maintenance session) clears every column.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_records_an_identity_and_the_un_mark_clears_it(pool: PgPool) {
    let (agent, group, dup) = writer_and_claim(&pool, "k13-mark").await;
    let canonical = fixture::seed_group_claim(&pool, agent, group, "k13-mark: canonical").await;
    as_app(&pool, agent, &[group], |mut conn| async move {
        let provenance =
            DuplicateProvenance::new("mark_duplicate", DuplicateProvenance::RULE_CALLER_ASSERTED)
                .marked_by(Some(agent));
        ClaimRepository::mark_duplicate_act_attributed_conn(
            &mut conn,
            None,
            ClaimId::from_uuid(dup),
            ClaimId::from_uuid(canonical),
            &provenance,
        )
        .await
        .expect("the mark lands");
        (conn, ())
    })
    .await;
    assert_eq!(
        record(&pool, dup).await,
        (
            Some("identity".into()),
            Some(canonical),
            Some(agent),
            true,
            false
        )
    );

    let bypass = fixture::bypass(&pool).await.1;
    let mut conn = pool.acquire().await.expect("conn");
    ClaimRepository::unmark_duplicate_act_conn(&mut conn, &bypass, ClaimId::from_uuid(dup))
        .await
        .expect("the un-mark lands");
    drop(conn);
    assert_eq!(
        record(&pool, dup).await,
        CLEARED,
        "the un-mark clears the record"
    );
}

/// A duplicate that another act already retired with `supersedes` left NULL is
/// refused as a state refusal: a retracted claim, a revision's predecessor and
/// a deprecated claim. The claim keeps the record and the empty pointer it
/// had, and no identity edge is written. Red before (backlog 5f0c974a): each
/// mark landed, and its un-mark would have made the claim current again.
///
/// CONTROL: a current claim of the same group is marked onto the same
/// canonical on the same kind of session.
#[sqlx::test(migrations = "../../migrations")]
async fn marking_an_already_retired_claim_is_refused_and_changes_nothing(pool: PgPool) {
    let (agent, group, retracted) = writer_and_claim(&pool, "k13-mark-retired").await;
    let canonical = fixture::seed_group_claim(&pool, agent, group, "k13-mr: canonical").await;
    let revised = fixture::seed_group_claim(&pool, agent, group, "k13-mr: revised").await;
    let deprecated = fixture::seed_group_claim(&pool, agent, group, "k13-mr: deprecated").await;
    let live = fixture::seed_group_claim(&pool, agent, group, "k13-mr: live").await;

    as_app(&pool, agent, &[group], |mut conn| async move {
        use sqlx::Acquire;
        let mut tx = conn.begin().await.expect("begin");
        ClaimRepository::retract_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(retracted),
            ClaimId::from_uuid(canonical),
            "k13 probe",
            "k13 probe",
        )
        .await
        .expect("retract");
        ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(revised),
            "k13-mr: the revision",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "k13 probe",
            SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("supersede");
        let n =
            ClaimRepository::deprecate_claim_if_current(&mut *tx, ClaimId::from_uuid(deprecated))
                .await
                .expect("deprecate");
        assert_eq!(n, 1, "PREMISE: deprecated");
        tx.commit().await.expect("commit");
        (conn, ())
    })
    .await;

    for (claim, kind) in [
        (retracted, "retraction"),
        (revised, "revision"),
        (deprecated, "withdrawal"),
    ] {
        let before = record(&pool, claim).await;
        assert_eq!(before.0.as_deref(), Some(kind), "PREMISE: retired");
        let err = as_app(&pool, agent, &[group], |mut conn| async move {
            let r = ClaimRepository::mark_duplicate_act_conn(
                &mut conn,
                ClaimId::from_uuid(claim),
                ClaimId::from_uuid(canonical),
            )
            .await;
            (conn, r)
        })
        .await
        .expect_err(kind);
        assert!(
            matches!(
                &err,
                epigraph_db::DbError::Refused {
                    kind: epigraph_db::RefusalKind::State,
                    message,
                } if message.contains("already retired") && message.contains(&claim.to_string())
            ),
            "{kind}: {err:?}"
        );
        assert_eq!(record(&pool, claim).await, before, "{kind}: same record");
        assert_eq!(
            mark_traces(&pool, claim).await,
            (None, 0),
            "{kind}: no pointer and no identity edge"
        );
    }

    as_app(&pool, agent, &[group], |mut conn| async move {
        ClaimRepository::mark_duplicate_act_conn(
            &mut conn,
            ClaimId::from_uuid(live),
            ClaimId::from_uuid(canonical),
        )
        .await
        .expect("CONTROL: a current claim is marked");
        (conn, ())
    })
    .await;
    assert_eq!(mark_traces(&pool, live).await, (Some(canonical), 1));
}

/// What a duplicate mark leaves on `claim`: its `supersedes` and the number of
/// `same_as` edges out of it.
async fn mark_traces(pool: &PgPool, claim: Uuid) -> (Option<Uuid>, i64) {
    sqlx::query_as(
        "SELECT supersedes, (SELECT count(*) FROM edges e \
                              WHERE e.source_id = c.id AND e.relationship = 'same_as') \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim's mark")
}

/// A privileged mark (the sweep's connection) records the marking agent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_privileged_mark_records_the_marking_agent(pool: PgPool) {
    let (agent, group, dup) = writer_and_claim(&pool, "k13-mark-priv").await;
    let canonical = fixture::seed_group_claim(&pool, agent, group, "k13: canonical").await;
    let (operator, _) = fixture::seed_agent_with_group(&pool, "k13-sweeper").await;
    let mut conn = pool.acquire().await.expect("conn");
    let provenance =
        DuplicateProvenance::new("dedup_sweep", DuplicateProvenance::RULE_EXACT_RESTATEMENT)
            .marked_by(Some(operator));
    ClaimRepository::mark_duplicate_act_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
        &provenance,
    )
    .await
    .expect("the mark lands");
    drop(conn);
    assert_eq!(
        record(&pool, dup).await,
        (
            Some("identity".into()),
            Some(canonical),
            Some(operator),
            true,
            false
        )
    );
}

/// A merge consolidation on an application session: every source is a
/// `merge` into the merged claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_consolidation_records_a_merge_into_the_merged_claim(pool: PgPool) {
    let (agent, group, s1) = writer_and_claim(&pool, "k13-merge").await;
    let s2 = fixture::seed_group_claim(&pool, agent, group, "k13-merge: second").await;
    let merged = as_app(&pool, agent, &[group], |mut conn| async move {
        let r = ClaimRepository::consolidate_act_conn(
            &mut conn,
            None,
            &[s1, s2],
            "k13: the merged claim",
            0.7,
            ConsolidateMode::Merge,
            "k13 merge",
            agent,
        )
        .await
        .expect("the merge lands");
        (conn, r.merged_id)
    })
    .await;
    for s in [s1, s2] {
        assert_eq!(
            record(&pool, s).await,
            (Some("merge".into()), Some(merged), Some(agent), true, false),
            "source {s}"
        );
    }
}

/// A deprecation on an application session: a `withdrawal` with no pointer.
/// Deprecating it again (or deprecating a claim another act retired) keeps
/// the record it has.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deprecation_records_a_withdrawal_and_never_overwrites_a_record(pool: PgPool) {
    let (agent, group, c) = writer_and_claim(&pool, "k13-deprecate").await;
    let (a2, _, old) = writer_and_claim(&pool, "k13-deprecate-revised").await;
    let mut tx = pool.begin().await.expect("begin");
    ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(old),
        "k13: revised before a deprecation",
        epigraph_core::TruthValue::new(0.6).expect("truth"),
        "k13 probe",
        SupersedeActor::new(a2, SupersedeTool::CustodialSupersede),
    )
    .await
    .expect("supersede");
    tx.commit().await.expect("commit");
    let before = record(&pool, old).await;
    as_app(&pool, agent, &[group], |mut conn| async move {
        let n = ClaimRepository::deprecate_claim_if_current(&mut *conn, ClaimId::from_uuid(c))
            .await
            .expect("deprecate");
        assert_eq!(n, 1);
        (conn, ())
    })
    .await;
    assert_eq!(
        record(&pool, c).await,
        (Some("withdrawal".into()), None, Some(agent), true, false)
    );

    // The unconditional deprecation, on the harness connection, of a
    // withdrawn claim and of a revised one: neither record changes.
    let c_before = record(&pool, c).await;
    for id in [c, old] {
        ClaimRepository::deprecate_claim(&pool, ClaimId::from_uuid(id))
            .await
            .expect("deprecate again");
    }
    assert_eq!(record(&pool, c).await, c_before);
    assert_eq!(
        record(&pool, old).await,
        before,
        "a revision is not re-typed by a later deprecation"
    );
}

/// The operator's withdrawal (privileged): `withdrawal` by the named
/// operator; the reversal clears the record.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_withdrawal_records_the_operator_and_its_reversal_clears_it(pool: PgPool) {
    let (_, _, c) = writer_and_claim(&pool, "k13-withdraw").await;
    let (operator, _) = fixture::seed_agent_with_group(&pool, "k13-operator").await;
    let run = Uuid::new_v4();
    let mut conn = pool.acquire().await.expect("conn");
    let n = ClaimRepository::deprecate_claim_if_current_by(
        &mut *conn,
        ClaimId::from_uuid(c),
        Some(operator),
    )
    .await
    .expect("withdraw");
    assert_eq!(n, 1);
    ClaimWithdrawalRepository::record(
        &mut conn,
        &NewClaimWithdrawal {
            claim_id: c,
            run_id: run,
            retired_by: operator,
            reason: "k13 probe",
            ruling: "k13 probe",
            prior_truth_value: Some(0.5),
        },
    )
    .await
    .expect("record");
    assert_eq!(
        record(&pool, c).await,
        (Some("withdrawal".into()), None, Some(operator), true, false)
    );
    let outcome = ClaimWithdrawalRepository::revive(&mut conn, c, run, operator, Uuid::new_v4())
        .await
        .expect("revive");
    assert_eq!(outcome, ReviveOutcome::Revived);
    drop(conn);
    assert_eq!(
        record(&pool, c).await,
        CLEARED,
        "the reversal clears the record"
    );
}

/// A hierarchical workflow's deprecation: a `withdrawal`; its revival (a
/// later generation reusing the claim) clears the record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_deprecation_records_a_withdrawal_and_its_revival_clears_it(pool: PgPool) {
    let (agent, group, c) = writer_and_claim(&pool, "k13-wf").await;
    as_app(&pool, agent, &[group], |mut conn| async move {
        let n = ClaimRepository::retire_for_workflow_deprecation(&mut *conn, ClaimId::from_uuid(c))
            .await
            .expect("retire");
        assert_eq!(n, 1);
        (conn, ())
    })
    .await;
    assert_eq!(
        record(&pool, c).await,
        (Some("withdrawal".into()), None, Some(agent), true, false)
    );
    let revived = as_app(&pool, agent, &[group], |mut conn| async move {
        let r = ClaimRepository::revive_workflow_deprecation_retired(&mut *conn, c)
            .await
            .expect("revive");
        (conn, r)
    })
    .await;
    assert!(revived);
    assert_eq!(
        record(&pool, c).await,
        CLEARED,
        "the revival clears the record"
    );
}
