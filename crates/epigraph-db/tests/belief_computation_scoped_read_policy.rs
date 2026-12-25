//! A group member reads group-private belief rows on the APPLICATION role, and
//! a non-member does not (backlog d1501f79, register entry `F-SHARD4-A4`).
//!
//! `epigraph-api/tests/belief_computation_scoped_read.rs` runs its scoped arm
//! as the harness superuser, so no policy filters it. Here every read runs as
//! `epigraph_app` through `ScopedPool::read_as`, the path a request takes, on
//! rows that belong to a claim private to a TEAM. The reading member did not
//! write them and holds only the `reader` role, so nothing but the membership
//! admits it.
//!
//! # Two filters, each measured alone
//!
//! A row is hidden from a non-member twice: by the table's row-security policy,
//! which reads the connection's stamp, and by the predicate `Viewer::splice`
//! puts in the statement, which reads the viewer bound to it. With both in
//! place, removing either one changes nothing a stranger sees. So besides the
//! ordinary reads (one principal for both), [`check`] crosses them:
//!
//! | connection stamped for | viewer bound | what hides the private row |
//! |---|---|---|
//! | stranger | member | the policy alone |
//! | member | stranger | the predicate alone |
//!
//! The last arm edits the test's own database, which `#[sqlx::test]` creates
//! and drops: with the tenancy policy dropped the member loses the row, and
//! with row security off the first crossed read returns it. So the member's
//! read rests on the policy and the crossed read measures it.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{
    DivergenceRepository, MassFunctionRepository, ScopedBeliefRepository, ScopedPool,
    SessionGucMode,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// The readers under test. Each answers for one claim with the ids of the rows
/// it returned.
#[derive(Clone, Copy, Debug)]
enum Reader {
    DivergenceLatest,
    DivergenceTop,
    ScopedBeliefGet,
    ScopedBeliefList,
    MassFunctionsForClaim,
}

impl Reader {
    fn table(self) -> &'static str {
        match self {
            Self::DivergenceLatest | Self::DivergenceTop => "ds_bayesian_divergence",
            Self::ScopedBeliefGet | Self::ScopedBeliefList => "ds_combined_beliefs",
            Self::MassFunctionsForClaim => "mass_functions",
        }
    }

    async fn read(self, conn: &mut PgConnection, viewer: &Viewer, claim: Uuid) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = match self {
            Self::DivergenceLatest => DivergenceRepository::get_latest(conn, viewer, claim)
                .await
                .expect("get_latest")
                .into_iter()
                .map(|r| r.id)
                .collect(),
            Self::DivergenceTop => DivergenceRepository::top_divergent(conn, viewer, 10)
                .await
                .expect("top_divergent")
                .into_iter()
                .filter(|r| r.claim_id == claim)
                .map(|r| r.id)
                .collect(),
            Self::ScopedBeliefGet => {
                ScopedBeliefRepository::get(conn, viewer, claim, "global", None)
                    .await
                    .expect("get")
                    .into_iter()
                    .map(|r| r.id)
                    .collect()
            }
            Self::ScopedBeliefList => ScopedBeliefRepository::list_for_claim(conn, viewer, claim)
                .await
                .expect("list_for_claim")
                .into_iter()
                .map(|r| r.id)
                .collect(),
            Self::MassFunctionsForClaim => {
                MassFunctionRepository::get_for_claim(conn, viewer, claim)
                    .await
                    .expect("get_for_claim")
                    .into_iter()
                    .map(|r| r.id)
                    .collect()
            }
        };
        ids.sort();
        ids
    }
}

/// One claim and the rows `reader` should return for it.
struct Planted {
    claim: Uuid,
    rows: Vec<Uuid>,
}

/// Seed `claim`'s belief rows and keep the ids `reader` answers with.
async fn plant(pool: &PgPool, reader: Reader, claim: Uuid, frame: Uuid, author: Uuid) -> Planted {
    let mut rows = match reader {
        Reader::DivergenceLatest | Reader::DivergenceTop => {
            vec![fixture::seed_divergence(pool, claim, frame, 0.7).await]
        }
        Reader::ScopedBeliefGet => {
            vec![fixture::seed_combined_belief(pool, claim, frame, "global", None).await]
        }
        Reader::ScopedBeliefList => vec![
            fixture::seed_combined_belief(pool, claim, frame, "global", None).await,
            fixture::seed_combined_belief(pool, claim, frame, "perspective", Some(Uuid::new_v4()))
                .await,
        ],
        Reader::MassFunctionsForClaim => {
            vec![fixture::seed_mass_function(pool, claim, frame, author).await]
        }
    };
    rows.sort();
    Planted { claim, rows }
}

/// `reader`'s answer about `claim` on an `epigraph_app` connection stamped for
/// `stamped`, with `bound` as the viewer in the statement.
async fn read(
    app: &ScopedPool,
    reader: Reader,
    stamped: &Viewer,
    bound: &Viewer,
    claim: Uuid,
) -> Vec<Uuid> {
    let mut conn = app.read_as(stamped).await.expect("stamped read");
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut *conn)
        .await
        .expect("current_user");
    assert_eq!(
        role, "epigraph_app",
        "CALIBRATION: the read must be policed"
    );
    let ids = reader.read(&mut conn, bound, claim).await;
    conn.commit().await.expect("close read");
    ids
}

async fn check(pool: PgPool, reader: Reader) {
    let (author, _) = fixture::seed_human_operator(&pool, "belief-author").await;
    let team = fixture::verb_team_group(&pool, "belief readers", author).await;
    let (member_id, _) = fixture::seed_human_operator(&pool, "belief-member").await;
    fixture::verb_team_group_add(&pool, team, member_id, "reader").await;
    let (stranger_id, _) = fixture::seed_agent_with_group(&pool, "belief-stranger").await;

    let frame = fixture::seed_frame(&pool, "belief-policy-frame").await;
    let private = fixture::seed_group_claim(&pool, author, team, "belief private").await;
    let private = plant(&pool, reader, private, frame, author).await;
    let public = fixture::seed_public_claim(&pool, author, "belief public").await;
    let public = plant(&pool, reader, public, frame, author).await;

    let table = reader.table();
    for row in &private.rows {
        let tenancy: (String, Uuid) = sqlx::query_as(&format!(
            "SELECT visibility::text, owner_group_id FROM {table} WHERE id = $1"
        ))
        .bind(row)
        .fetch_one(&pool)
        .await
        .expect("the planted row's tenancy");
        assert_eq!(
            tenancy,
            ("group".to_string(), team),
            "CALIBRATION: the {table} row must be private to the team"
        );
    }

    let member = Viewer::resolve(&pool, member_id).await.expect("member");
    let stranger = Viewer::resolve(&pool, stranger_id).await.expect("stranger");
    let url = fixture::database_url_for(&pool).await;
    let none: Vec<Uuid> = Vec::new();

    for mode in [SessionGucMode::Session, SessionGucMode::Transaction] {
        let app = ScopedPool::connect_downgraded_for_tests(&url, mode, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
        let what = format!("{reader:?}, {mode:?}");

        assert_eq!(
            read(&app, reader, &member, &member, private.claim).await,
            private.rows,
            "{what}: a member must read the team's private rows"
        );
        assert_eq!(
            read(&app, reader, &stranger, &stranger, private.claim).await,
            none,
            "{what}: a non-member must not"
        );
        // Every read that must come back empty has a public partner, so a
        // reader that answers nothing at all cannot pass.
        for (stamped, bound, filter) in [
            (&stranger, &stranger, "both filters"),
            (&stranger, &member, "the policy"),
            (&member, &stranger, "the predicate"),
        ] {
            assert_eq!(
                read(&app, reader, stamped, bound, public.claim).await,
                public.rows,
                "{what}: CALIBRATION: {filter} must admit the public rows"
            );
        }
        assert_eq!(
            read(&app, reader, &stranger, &member, private.claim).await,
            none,
            "{what}: the {table} policy alone must hide the rows from a stranger's session"
        );
        assert_eq!(
            read(&app, reader, &member, &stranger, private.claim).await,
            none,
            "{what}: the reader's predicate alone must hide the rows from a stranger's viewer"
        );
    }

    // What the reads above rest on, shown by removing it from this test's own
    // database.
    let app =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    sqlx::query(&format!("DROP POLICY {table}_tenancy ON {table}"))
        .execute(&pool)
        .await
        .expect("drop the tenancy policy");
    assert_eq!(
        read(&app, reader, &member, &member, private.claim).await,
        none,
        "{reader:?}: without the {table} policy the member must lose the rows, or the \
         member's read above does not depend on it"
    );
    sqlx::query(&format!("ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"))
        .execute(&pool)
        .await
        .expect("disable row security");
    assert_eq!(
        read(&app, reader, &stranger, &member, private.claim).await,
        private.rows,
        "{reader:?}: with row security off a stranger's session must see the rows, or the \
         policy-only read above measures something else"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn divergence_get_latest_serves_a_member_and_not_a_stranger(pool: PgPool) {
    check(pool, Reader::DivergenceLatest).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn divergence_top_divergent_serves_a_member_and_not_a_stranger(pool: PgPool) {
    check(pool, Reader::DivergenceTop).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn scoped_belief_get_serves_a_member_and_not_a_stranger(pool: PgPool) {
    check(pool, Reader::ScopedBeliefGet).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn scoped_belief_list_for_claim_serves_a_member_and_not_a_stranger(pool: PgPool) {
    check(pool, Reader::ScopedBeliefList).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn mass_functions_get_for_claim_serves_a_member_and_not_a_stranger(pool: PgPool) {
    check(pool, Reader::MassFunctionsForClaim).await;
}
