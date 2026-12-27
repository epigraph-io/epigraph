//! A sealed claim is not edited in place: every repository writer of a claim's
//! labels or properties refuses one with `claim_sealed` and writes nothing,
//! and an edit that waited for a seal of the same claim is refused by it.
//!
//! The claims here are sealed by the seal itself
//! (`PrivatizationRepository::seal_claims_conn`), so the row carries the
//! sealed body, no labels and no properties, beside its ciphertext row.
//!
//! # Verified to fail
//!
//! With `not_sealed_sql` answering `(true)` and `refuse_sealed_edit_conn`
//! answering `Ok(())`, every test here fails on its first refusal, the race
//! included.

use std::time::{Duration, Instant};

use epigraph_core::ClaimId;
use epigraph_db::repos::privatization::{
    seal_content_sentinel, PrivatizationRepository, SealCommitItem,
};
use epigraph_db::{
    AdminClaimAction, AdminToken, ClaimRepository, DbError, HypothesisRepository, PatchClaimInput,
    RefusalKind, Viewer,
};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

/// A word only the edits carry.
const WORD: &str = "tribromide";

async fn seal(conn: &mut PgConnection, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&mut *conn)
    .await
    .expect("key epoch");
    let item = SealCommitItem {
        claim_id: claim,
        content_ct: vec![0xAA; 48],
        labels_ct: vec![0xAB; 48],
        properties_ct: vec![0xAC; 48],
        content_hash: claim.as_bytes().repeat(2),
        versions: vec![],
        evidence: vec![],
    };
    let sealed = PrivatizationRepository::seal_claims_conn(conn, group, 0, &[item], None)
        .await
        .expect("seal");
    assert_eq!(sealed, vec![claim]);
}

struct Sealed {
    viewer: Viewer,
    claim: Uuid,
}

async fn sealed_claim(pool: &PgPool, label: &str) -> Sealed {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    let claim = fixture::seed_group_claim(pool, agent, group, label).await;
    let mut tx = pool.begin().await.expect("begin");
    seal(&mut tx, claim, group).await;
    tx.commit().await.expect("commit");
    Sealed {
        viewer: Viewer::resolve(pool, agent).await.expect("viewer"),
        claim,
    }
}

async fn row(pool: &PgPool, claim: Uuid) -> (String, Vec<String>, Value) {
    sqlx::query_as("SELECT content, labels, properties FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

fn assert_sealed<T: std::fmt::Debug>(out: Result<T, DbError>, claim: Uuid, what: &str) {
    match out {
        Err(DbError::Refused {
            kind: RefusalKind::State,
            message,
        }) => assert!(
            message.starts_with("claim_sealed: ")
                && message.contains(&claim.to_string())
                && epigraph_db::claim_sealed_code(&message) == Some(epigraph_db::CLAIM_SEALED),
            "{what}: {message}"
        ),
        other => panic!("{what}: expected claim_sealed, got {other:?}"),
    }
}

async fn assert_untouched(pool: &PgPool, claim: Uuid, what: &str) {
    assert_eq!(
        row(pool, claim).await,
        (seal_content_sentinel(claim), vec![], json!({})),
        "{what}: the sealed row changed"
    );
}

fn words() -> Vec<String> {
    vec![WORD.to_string()]
}

fn props() -> Value {
    json!({ "note": WORD })
}

fn patch(labels: bool, properties: bool) -> PatchClaimInput {
    PatchClaimInput {
        trace_id: None,
        properties: properties.then(props),
        add_labels: if labels { words() } else { vec![] },
        remove_labels: vec![],
    }
}

/// Every writer, one after another, each on its own transaction; then the same
/// calls on a claim that is not sealed land, so none is refused for another
/// reason.
#[sqlx::test(migrations = "../../migrations")]
async fn every_writer_of_labels_and_properties_refuses_a_sealed_claim(pool: PgPool) {
    let s = sealed_claim(&pool, "every writer").await;
    let (id, typed) = (s.claim, ClaimId::from_uuid(s.claim));

    let out = ClaimRepository::update_labels(&pool, id, &words(), &[]).await;
    assert_sealed(out, id, "update_labels, add");
    let out = ClaimRepository::update_labels(&pool, id, &[], &words()).await;
    assert_sealed(out, id, "update_labels, remove");
    let out = ClaimRepository::set_properties(&pool, typed, props()).await;
    assert_sealed(out, id, "set_properties");

    let mut tx = pool.begin().await.expect("begin");
    let out = ClaimRepository::update_labels_conn(&mut tx, id, &words(), &[]).await;
    assert_sealed(out, id, "update_labels_conn");
    let out = ClaimRepository::set_properties_conn(&mut tx, typed, props()).await;
    assert_sealed(out, id, "set_properties_conn");
    let out = ClaimRepository::merge_properties(&mut tx, &s.viewer, typed, &props()).await;
    assert_sealed(out, id, "merge_properties");
    for (labels, properties) in [(true, false), (false, true), (true, true)] {
        let out =
            ClaimRepository::patch_claim_atomic_conn(&mut tx, typed, &patch(labels, properties))
                .await;
        assert_sealed(out, id, "patch_claim_atomic_conn");
    }
    let out = HypothesisRepository::set_voi_score_conn(&mut tx, &s.viewer, id, 0.5).await;
    assert_sealed(out, id, "set_voi_score_conn");
    let out = HypothesisRepository::mark_promoted_conn(&mut tx, &s.viewer, id).await;
    assert_sealed(out, id, "mark_promoted_conn");
    // Committed, so what a refused call left behind would stay.
    tx.commit().await.expect("commit");
    assert_untouched(&pool, id, "after every writer").await;

    let (agent, group) = fixture::seed_agent_with_group(&pool, "control").await;
    let open = fixture::seed_group_claim(&pool, agent, group, "an open claim").await;
    let typed = ClaimId::from_uuid(open);
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let mut tx = pool.begin().await.expect("begin");
    ClaimRepository::set_properties_conn(&mut tx, typed, props())
        .await
        .expect("set_properties_conn");
    ClaimRepository::update_labels_conn(&mut tx, open, &words(), &[])
        .await
        .expect("update_labels_conn");
    assert!(
        ClaimRepository::merge_properties(&mut tx, &viewer, typed, &json!({"m": 1}))
            .await
            .expect("merge_properties")
    );
    ClaimRepository::patch_claim_atomic_conn(&mut tx, typed, &patch(true, true))
        .await
        .expect("patch_claim_atomic_conn");
    HypothesisRepository::set_voi_score_conn(&mut tx, &viewer, open, 0.5)
        .await
        .expect("set_voi_score_conn");
    assert_eq!(
        HypothesisRepository::mark_promoted_conn(&mut tx, &viewer, open)
            .await
            .expect("mark_promoted_conn"),
        1
    );
    tx.commit().await.expect("commit");
    let (_, labels, properties) = row(&pool, open).await;
    assert_eq!(labels, words());
    assert_eq!(properties["note"], WORD);
}

/// The refusal says a missing claim is missing, and a retired sealed claim is
/// still sealed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_missing_claim_is_missing_and_a_retired_sealed_one_is_sealed(pool: PgPool) {
    let nobody = Uuid::new_v4();
    let out = ClaimRepository::update_labels(&pool, nobody, &words(), &[]).await;
    assert!(matches!(out, Err(DbError::NotFound { .. })), "{out:?}");
    let out = ClaimRepository::set_properties(&pool, ClaimId::from_uuid(nobody), props()).await;
    assert!(matches!(out, Err(DbError::NotFound { .. })), "{out:?}");

    let s = sealed_claim(&pool, "retired").await;
    let retired = ClaimRepository::deprecate_claim_if_current(&pool, ClaimId::from_uuid(s.claim))
        .await
        .expect("retire");
    assert_eq!(retired, 1);
    let out = ClaimRepository::update_labels(&pool, s.claim, &words(), &[]).await;
    assert_sealed(out, s.claim, "a retired sealed claim");
}

/// A patch of the trace alone edits none of what a seal covers.
#[sqlx::test(migrations = "../../migrations")]
async fn a_patch_of_the_trace_alone_is_admitted(pool: PgPool) {
    let s = sealed_claim(&pool, "trace only").await;
    let mut tx = pool.begin().await.expect("begin");
    let diff = ClaimRepository::patch_claim_atomic_conn(
        &mut tx,
        ClaimId::from_uuid(s.claim),
        &patch(false, false),
    )
    .await
    .expect("no label and no property is edited");
    assert_eq!((diff.after_labels, diff.after_props), (vec![], json!({})));
    tx.commit().await.expect("commit");
    assert_untouched(&pool, s.claim, "a trace patch").await;
}

/// Each mark alone refuses: the ciphertext row under a plain body, and the
/// sealed body where the session sees no ciphertext row (a claim that changed
/// owner after its seal, on the application role). Only the first offers an
/// unseal.
#[sqlx::test(migrations = "../../migrations")]
async fn either_mark_of_a_seal_refuses(pool: PgPool) {
    let s = sealed_claim(&pool, "either mark").await;
    sqlx::query("UPDATE claims SET content = 'a plain body' WHERE id = $1")
        .bind(s.claim)
        .execute(&pool)
        .await
        .expect("a plain body");
    let err = ClaimRepository::update_labels(&pool, s.claim, &words(), &[])
        .await
        .expect_err("the ciphertext row refuses");
    assert!(err.to_string().contains("unseal it first"), "{err}");

    let moved = sealed_claim(&pool, "moved").await;
    let (writer, owning) = fixture::seed_agent_with_group(&pool, "owning writer").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(moved.claim)
        .bind(owning)
        .execute(&pool)
        .await
        .expect("move the claim");
    let url = fixture::database_url_for(&pool).await;
    let scoped = epigraph_db::ScopedPool::connect_downgraded_for_tests(
        &url,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let viewer = Viewer::resolve(&pool, writer).await.expect("viewer");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin");
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_encryption")
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    assert_eq!(seen, 0, "PREMISE: the new owner sees no ciphertext row");
    let out = ClaimRepository::update_labels_conn(&mut tx, moved.claim, &words(), &[]).await;
    if let Err(e) = &out {
        assert!(!e.to_string().contains("unseal it first"), "{e}");
    }
    assert_sealed(out, moved.claim, "the sealed body alone");
    let out =
        ClaimRepository::set_properties_conn(&mut tx, ClaimId::from_uuid(moved.claim), props())
            .await;
    assert_sealed(out, moved.claim, "the sealed body alone, properties");
    drop(tx);
    assert_untouched(&pool, moved.claim, "a moved sealed claim").await;
}

async fn admin_token(pool: &PgPool, agent: Uuid) -> AdminToken {
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $1::text, 'admin', 'human', ARRAY['claims:admin'], ARRAY['claims:admin'], \
                 'active', $2)",
    )
    .bind(client)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed the admin's client");
    AdminToken {
        client_id: client,
        jti: Uuid::new_v4(),
    }
}

/// Which writer a race runs.
#[derive(Debug, Clone, Copy)]
enum Edit {
    Labels,
    SetProperties,
    MergeProperties,
    PatchLabels,
    PatchProperties,
    Voi,
    Promote,
    Admin,
}

const EDITS: [Edit; 8] = [
    Edit::Labels,
    Edit::SetProperties,
    Edit::MergeProperties,
    Edit::PatchLabels,
    Edit::PatchProperties,
    Edit::Voi,
    Edit::Promote,
    Edit::Admin,
];

async fn run(
    edit: Edit,
    conn: &mut PgConnection,
    viewer: &Viewer,
    token: AdminToken,
    id: Uuid,
) -> Result<(), DbError> {
    let typed = ClaimId::from_uuid(id);
    match edit {
        Edit::Labels => ClaimRepository::update_labels_conn(conn, id, &words(), &[])
            .await
            .map(drop),
        Edit::SetProperties => ClaimRepository::set_properties_conn(conn, typed, props()).await,
        Edit::MergeProperties => ClaimRepository::merge_properties(conn, viewer, typed, &props())
            .await
            .map(drop),
        Edit::PatchLabels => {
            ClaimRepository::patch_claim_atomic_conn(conn, typed, &patch(true, false))
                .await
                .map(drop)
        }
        Edit::PatchProperties => {
            ClaimRepository::patch_claim_atomic_conn(conn, typed, &patch(false, true))
                .await
                .map(drop)
        }
        Edit::Voi => HypothesisRepository::set_voi_score_conn(conn, viewer, id, 0.5).await,
        Edit::Promote => HypothesisRepository::mark_promoted_conn(conn, viewer, id)
            .await
            .map(drop),
        Edit::Admin => ClaimRepository::admin_patch_claim_conn(
            conn,
            token,
            id,
            AdminClaimAction::PatchClaim,
            &words(),
            &[],
            Some(&props()),
            None,
        )
        .await
        .map(drop),
    }
}

/// An edit that waited for a seal of the same claim is refused once the seal
/// commits, by every writer: what decides is read from the locked row, so an
/// edit cannot miss a seal it queued behind. The admin's audited path
/// included, whose own audit row goes with its transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edit_that_waited_for_a_seal_is_refused(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "edit race").await;
    let token = admin_token(&pool, agent).await;
    for edit in EDITS {
        let claim =
            fixture::seed_group_claim(&pool, agent, group, &format!("to be sealed {edit:?}")).await;
        let mut sealing = pool.begin().await.expect("begin the seal");
        seal(&mut sealing, claim, group).await;

        let (pid_tx, pid_rx) = tokio::sync::oneshot::channel::<i32>();
        let racing = tokio::spawn({
            let pool = pool.clone();
            let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
            async move {
                let mut tx = pool.begin().await.expect("begin");
                let pid: i32 = sqlx::query_scalar(
                    "SELECT pg_backend_pid() FROM (SELECT \
                       set_config('epigraph.principal_id', $1, true)) s",
                )
                .bind(agent.to_string())
                .fetch_one(&mut *tx)
                .await
                .expect("pid");
                pid_tx.send(pid).expect("send pid");
                let out = run(edit, &mut tx, &viewer, token, claim).await;
                if out.is_ok() {
                    tx.commit().await.expect("commit");
                }
                out
            }
        });
        let pid = pid_rx.await.expect("pid");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                WHERE pid = $1 AND wait_event_type = 'Lock')",
            )
            .bind(pid)
            .fetch_one(&pool)
            .await
            .expect("poll pg_stat_activity");
            if waiting {
                break;
            }
            assert!(
                !racing.is_finished() && Instant::now() < deadline,
                "{edit:?} never waited for the seal"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        sealing.commit().await.expect("commit the seal");

        assert_sealed(racing.await.expect("join"), claim, &format!("{edit:?}"));
        assert_untouched(&pool, claim, &format!("{edit:?}")).await;
    }
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(audited, 0, "a refused admin edit leaves no audit row");
}
