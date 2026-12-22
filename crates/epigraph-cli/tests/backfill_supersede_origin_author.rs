//! The tenancy backfill keys a claim on the author of its supersede chain's
//! ROOT, never on a successor's credit (ownership P3, backlog 3d02368f).
//!
//! Since P3 a supersede successor is credited to the agent that wrote it. A
//! custodian is a registered human operator, so a custodial supersede of an
//! UNLINKED author's world-owned claim leaves a world-owned successor whose
//! `claims.agent_id` is that human. The backfill's claims arm read
//! `claims.agent_id`, so after such a supersede:
//!
//! * `verify --legacy-owner platform` (a deploy step) counted the successor as
//!   a claim that should have been stamped and exited 1;
//! * `run --legacy-owner platform` moved the successor into the human's
//!   personal group, out of the platform corpus its predecessor stays in;
//! * `run --legacy-owner operator` stamped it to the human's group rather than
//!   the unlinked author's own personal group, where the predecessor goes.
//!
//! The successor restates the unlinked author's claim, so the backfill
//! classifies it by that author, as it did before P3, when the successor
//! carried the predecessor's author.
//!
//! Verified to fail with the claims arm reading `claims.agent_id` (the tree
//! before this change): the platform test fails at the second `verify`
//! (exit 1, "claims still owned by the world group"), and the operator test
//! finds the successor in the human's personal group.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-tenancy-backfill");
const WORLD: Uuid = Uuid::nil();

async fn run_backfill(pool: &PgPool, args: &[&str]) -> (i32, String) {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn epigraph-tenancy-backfill");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn owner_and_author(pool: &PgPool, id: Uuid) -> (Uuid, Uuid) {
    sqlx::query_as("SELECT owner_group_id, agent_id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("claim")
}

/// The custodial supersede act (the shape `custodial-supersede --apply`
/// leaves): a privileged session, `custodian` writing the successor.
async fn custodial_supersede(pool: &PgPool, claim: Uuid, custodian: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new, _) = epigraph_db::ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            epigraph_core::ClaimId::from_uuid(claim),
            "a custodial restatement of an unlinked author's claim",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "backfill origin-author pin",
            epigraph_db::SupersedeActor::new(
                custodian,
                epigraph_db::SupersedeTool::CustodialSupersede,
            ),
        )
        .await
        .expect("the custodial act");
        tx.commit().await.expect("commit");
        (conn, new)
    })
    .await
}

/// `platform`: the unlinked author's claim is platform corpus, and so is its
/// custodial successor. `verify` passes after the supersede and a re-run
/// leaves the successor world-owned.
#[sqlx::test(migrations = "../../migrations")]
async fn a_custodial_successor_of_corpus_stays_corpus_under_platform(pool: PgPool) {
    let (custodian, _) = fixture::seed_human_operator(&pool, "custodian").await;
    let (unlinked, _) = fixture::seed_agent_with_group(&pool, "unlinked legacy author").await;
    let legacy = fixture::seed_public_claim(&pool, unlinked, "an unlinked author's claim").await;

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "platform"]).await;
    assert_eq!(code, 0, "the backfill completes:\n{stderr}");
    let (code, stderr) = run_backfill(&pool, &["verify", "--legacy-owner", "platform"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: verify passes before the act:\n{stderr}"
    );
    assert_eq!(
        owner_and_author(&pool, legacy).await,
        (WORLD, unlinked),
        "CALIBRATION: the unlinked author's claim is platform corpus"
    );

    let successor = custodial_supersede(&pool, legacy, custodian).await;
    assert_eq!(
        owner_and_author(&pool, successor).await,
        (WORLD, custodian),
        "CALIBRATION: a world-owned successor credited to the custodian (P3)"
    );

    let (code, stderr) = run_backfill(&pool, &["verify", "--legacy-owner", "platform"]).await;
    assert_eq!(
        code, 0,
        "a custodial successor of corpus is corpus, not residue:\n{stderr}"
    );
    assert!(!stderr.contains("claims still owned"), "{stderr}");

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "platform"]).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        owner_and_author(&pool, successor).await,
        (WORLD, custodian),
        "the run must not move the successor into the custodian's group"
    );

    // CONTROL: the arm still stamps the custodian's OWN world-owned claim (a
    // registered human's rows are stamped under platform), so the successor
    // staying put is the origin keying, not an arm that stamps nothing.
    let own = fixture::seed_public_claim(&pool, custodian, "the custodian's own claim").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "platform"]).await;
    assert_eq!(code, 0, "{stderr}");
    assert_ne!(
        owner_and_author(&pool, own).await.0,
        WORLD,
        "CONTROL: a human operator's own claim is stamped"
    );
}

/// `operator`: every world-owned claim is stamped by its author, so the
/// successor goes where its predecessor goes, the unlinked author's own
/// personal group, never the custodian's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_custodial_successor_follows_its_origin_author_under_operator(pool: PgPool) {
    let (custodian, custodian_group) = fixture::seed_human_operator(&pool, "custodian").await;
    let (unlinked, unlinked_group) =
        fixture::seed_agent_with_group(&pool, "unlinked legacy author").await;
    let legacy = fixture::seed_public_claim(&pool, unlinked, "an unlinked author's claim").await;
    let successor = custodial_supersede(&pool, legacy, custodian).await;
    assert_eq!(
        owner_and_author(&pool, successor).await,
        (WORLD, custodian),
        "CALIBRATION: a world-owned successor credited to the custodian (P3)"
    );

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(owner_and_author(&pool, legacy).await.0, unlinked_group);
    let owner = owner_and_author(&pool, successor).await.0;
    assert_ne!(owner, custodian_group, "never the custodian's group");
    assert_eq!(
        owner, unlinked_group,
        "the successor follows the author whose claim it restates"
    );
}
