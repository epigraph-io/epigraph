//! What a claim shows new readers while a supersession upstream is unfinished.
//!
//! S believes 0.6 from its evidence. X holds S's support and no evidence of its
//! own, and supports T, which supports U. All are private to their author. N
//! replaces X, and then X or N is published, or shared with a team, together with
//! T and U; S stays private. A reader who cannot read S never sees a number on T
//! or U, or a BBA with mass in it, that came from S: not at once, not once the
//! act is followed up while the supersession's cascade is still to run, and not
//! after that cascade.

#[path = "privatization_fixture.rs"]
mod fx;

use epigraph_db::{
    visibility::Viewer, ClaimRepository, MassFunctionRepository, SupersedeActor, SupersedeTool,
};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief, EdgeFactorOutcome,
};
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

/// What a reader sees of a claim it can read: its number, and the most mass that
/// an edge BBA on it gives a hypothesis.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Seen {
    betp: Option<f64>,
    mass: f64,
}

impl Seen {
    /// No belief, and no BBA that gives one.
    fn nothing(&self) -> bool {
        self.betp.is_none_or(|p| (p - 0.5).abs() < 1e-9) && self.mass < 1e-9
    }
}

struct Case {
    pool: PgPool,
    /// As the application role, under the row policies.
    app: PgPool,
    agent: Uuid,
    team: Uuid,
    reader: Uuid,
    source: Uuid,
    old: Uuid,
    new: Uuid,
    next: Uuid,
    last: Uuid,
}

async fn wire(pool: &PgPool, agent: Uuid, from: Uuid, to: Uuid) {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(from)
    .bind(to)
    .fetch_one(pool)
    .await
    .expect("insert a link");
    let (_held, bypass) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let wired = auto_wire_ds_for_edge(&mut conn, &bypass, edge, agent, from, to, "supports")
        .await
        .expect("wire");
    assert_eq!(wired, EdgeFactorOutcome::Wired, "PREMISE");
}

async fn migrate(c: &Case) {
    let (_held, bypass) = viewer_fixture::bypass(&c.pool).await;
    let mut conn = c.pool.acquire().await.expect("acquire");
    ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, &bypass, c.old, c.new)
        .await
        .expect("move the links");
}

async fn cascade(c: &Case) {
    let (_held, bypass) = viewer_fixture::bypass(&c.pool).await;
    let mut conn = c.pool.acquire().await.expect("acquire");
    let report = epigraph_engine::retraction_cascade::cascade_after_supersede(
        &mut conn, &bypass, c.old, c.new,
    )
    .await;
    assert!(report.errors.is_empty(), "{report:?}");
}

async fn follow_up(c: &Case) {
    let (_held, bypass) = viewer_fixture::bypass(&c.pool).await;
    let mut conn = c.pool.acquire().await.expect("acquire");
    epigraph_engine::admin_cascade::replay_deferred(&mut conn, &bypass, "test", 1_000, 5)
        .await
        .expect("replay");
}

/// `claim` as the new reader reads it, under the row policies.
async fn seen(c: &Case, claim: Uuid) -> Option<Seen> {
    let mut tx = c.app.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, true), \
                set_config('epigraph.group_ids', $2, true), \
                set_config('epigraph.writable_group_ids', '', true)",
    )
    .bind(c.reader.to_string())
    .bind(c.team.to_string())
    .execute(&mut *tx)
    .await
    .expect("stamp the reader");
    let betp: Option<Option<f64>> =
        sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_optional(&mut *tx)
            .await
            .expect("read the number");
    let masses: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT masses FROM mass_functions \
          WHERE claim_id = $1 AND slot_kind = 'edge' AND retracted_at IS NULL",
    )
    .bind(claim)
    .fetch_all(&mut *tx)
    .await
    .expect("read the BBAs");
    let mass = masses
        .iter()
        .filter_map(|m| m.as_object())
        .flatten()
        .filter(|(set, _)| set.as_str() == "0" || set.as_str() == "1")
        .filter_map(|(_, m)| m.as_f64())
        .fold(0.0, f64::max);
    betp.map(|betp| Seen { betp, mass })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Publish,
    Share,
}

/// `of_old`: the act names X, before the links move to N; else N, after that.
async fn run(pool: PgPool, act: Act, of_old: bool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "author").await;
    viewer_fixture::make_human_operator(&pool, agent).await;
    let (reader, _) = viewer_fixture::seed_agent_with_group(&pool, "reader").await;
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .execute(&pool)
    .await
    .expect("seed a team");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer'), ($1, $3, ''::bytea, 0, 'reader')",
    )
    .bind(team)
    .bind(agent)
    .bind(reader)
    .execute(&pool)
    .await
    .expect("join the team");

    let private = |tag: &'static str| viewer_fixture::seed_group_claim(&pool, agent, group, tag);
    let s = private("S").await;
    let old = private("X").await;
    let (next, last) = (private("T").await, private("U").await);
    {
        let (_held, bypass) = viewer_fixture::bypass(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let frame = ensure_binary_frame(&mut conn, &bypass)
            .await
            .expect("frame");
        let ev = viewer_fixture::seed_evidence(&pool, s, "testimony").await;
        MassFunctionRepository::store_for_evidence(
            &pool,
            s,
            frame,
            Some(agent),
            Some(ev),
            &serde_json::json!({"0": 0.6, "0,1": 0.4}),
            None,
            Some("auto_wire"),
            Some(1.0),
            None,
            "unknown",
            Some(ev),
        )
        .await
        .expect("store a BBA");
        recompute_claim_cached_belief(&mut conn, &bypass, s)
            .await
            .expect("fold");
    }
    wire(&pool, agent, s, old).await;
    wire(&pool, agent, old, next).await;
    wire(&pool, agent, next, last).await;
    for (claim, want) in [(next, 0.594_08), (last, 0.552_684_8)] {
        let shown: f64 = sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the number");
        assert!((shown - want).abs() < 1e-9, "PREMISE: {shown}");
    }

    let mut tx = pool.begin().await.expect("begin");
    let (new, _) = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        epigraph_core::ClaimId::from_uuid(old),
        "X, restated",
        epigraph_core::TruthValue::clamped(0.5),
        "restated",
        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("the supersede act");
    tx.commit().await.expect("commit the act");
    let c = Case {
        app: viewer_fixture::downgraded_pool(&pool, "epigraph_app").await,
        pool,
        agent,
        team,
        reader,
        source: s,
        old,
        new,
        next,
        last,
    };
    if !of_old {
        migrate(&c).await;
    }
    for claim in [s, c.old, c.new, next, last] {
        assert_eq!(seen(&c, claim).await, None, "PREMISE: private");
    }

    let named = [if of_old { c.old } else { c.new }, next, last];
    {
        let scoped = viewer_fixture::scoped_pool(&c.pool).await;
        let viewer = Viewer::resolve(&c.pool, c.agent).await.expect("resolve");
        let mut tx = scoped.begin_as(&viewer).await.expect("begin the act");
        let done: Vec<String> = match act {
            Act::Publish => {
                epigraph_engine::visibility_act::publicize_claims(&mut tx, &viewer, &named, "go")
                    .await
                    .expect("publicize")
                    .into_iter()
                    .map(|o| o.outcome)
                    .collect()
            }
            Act::Share => epigraph_engine::visibility_act::share_claims_with_team(
                &mut tx, &viewer, &named, c.team, "go", false, None,
            )
            .await
            .expect("share")
            .results
            .into_iter()
            .map(|o| o.outcome)
            .collect(),
        };
        let expected = match act {
            Act::Publish => "publicized",
            Act::Share => "shared",
        };
        assert_eq!(done, [expected; 3], "PREMISE");
        tx.commit().await.expect("commit the act");
    }
    shows_nothing(&c, "at once").await;
    follow_up(&c).await;
    shows_nothing(&c, "followed up, the cascade still to run").await;
    if of_old {
        migrate(&c).await;
        shows_nothing(&c, "the links moved").await;
        follow_up(&c).await;
    }
    cascade(&c).await;
    shows_nothing(&c, "after the cascade").await;
    follow_up(&c).await;
    shows_nothing(&c, "and followed up").await;
}

async fn shows_nothing(c: &Case, when: &str) {
    for (name, claim) in [("T", c.next), ("U", c.last)] {
        let seen = seen(c, claim).await.expect("the reader can read it now");
        assert!(seen.nothing(), "{when}: {name} shows {seen:?}");
    }
    assert_eq!(seen(c, c.source).await, None, "{when}: S is private");
}

macro_rules! readers {
    ($($name:ident: $act:ident, $old:literal;)*) => {$(
        #[sqlx::test(migrations = "../../migrations")]
        async fn $name(pool: PgPool) {
            run(pool, Act::$act, $old).await;
        }
    )*};
}

readers! {
    the_superseded_claim_is_published: Publish, true;
    the_superseded_claim_is_shared: Share, true;
    the_successor_is_published: Publish, false;
    the_successor_is_shared: Share, false;
}
