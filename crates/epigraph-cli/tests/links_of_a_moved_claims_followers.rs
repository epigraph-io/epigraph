//! The links of a claim's experiment, result and analysis after the claim moves.
//!
//! An experiment, its results and an analysis are read by whoever reads the claim
//! they are about. Each of the four acts that change who that is (an author's
//! take-back, the apply of a privatization plan, `restrict-claims` and
//! `regroup-claims`) must leave their links, in both directions, so that
//!
//! * nobody outside the claim's new group reads a link that was public, and
//! * a link that is private to a third group is not read by the claim's group.
//!
//! The other end of every link is a public claim, so the link's own tuple is all
//! that keeps a reader out. Every wrong link is listed, not only the first.

#[path = "../../epigraph-api/tests/privatization_fixture.rs"]
mod fx;

use epigraph_db::visibility::Viewer;
use fx::viewer_fixture as fixture;
use sqlx::{PgConnection, PgPool};
use std::process::Command;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    TakeBack,
    PlanApply,
    Restrict,
    Regroup,
}

impl Act {
    /// `regroup-claims` holds a claim when one of these links is public, or names
    /// a group that the ends do not: it moves private rows only, and drops no
    /// group a link asks for. `restrict-claims` holds a claim when one of them is
    /// private to a third group, as it does for a link of the claim itself.
    fn holds(self, shape: Shape) -> bool {
        match self {
            Self::Regroup => shape != Shape::AsWritten,
            Self::Restrict => matches!(shape, Shape::ThirdDeclared | Shape::ThirdUnrecorded),
            Self::TakeBack | Self::PlanApply => false,
        }
    }
}

/// What a link looks like before the act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// As the database writes it: the meet of its two ends.
    AsWritten,
    /// Stored public, whatever its ends are.
    Public,
    /// Private to the third group, which the writer declared.
    ThirdDeclared,
    /// Private to the third group with no record of who said so, as rows are that
    /// are older than the record.
    ThirdUnrecorded,
}

struct World {
    pool: PgPool,
    plans: fx::World,
    /// The claims' author, who also runs the operator commands.
    author: Uuid,
    /// The group the claims are of before the act.
    from: Uuid,
    /// The group that alone reads them after it.
    to: Uuid,
    /// The other end of every link.
    other: Uuid,
    third: Uuid,
    /// Members of `from`, `to` and `third`, and of no other of these groups.
    from_reader: Uuid,
    to_reader: Uuid,
    third_reader: Uuid,
    outsider: Uuid,
}

async fn a_reader_of(pool: &PgPool, group: Uuid, label: &str) -> Uuid {
    // Only a person is a member of a team by name.
    let (agent, _) = fixture::seed_human_operator(pool, label).await;
    let team: bool = sqlx::query_scalar("SELECT kind = 'team' FROM groups WHERE id = $1")
        .bind(group)
        .fetch_one(pool)
        .await
        .expect("the group's kind");
    if team {
        fixture::verb_team_group_add(pool, group, agent, "reader").await;
    } else {
        fixture::seed_membership(pool, agent, group, "reader").await;
    }
    agent
}

async fn world(pool: PgPool, act: Act) -> World {
    let plans = fx::World::seed(&pool).await;
    let (author, _) = fixture::seed_human_operator(&pool, "mover").await;
    let from = fixture::verb_team_group(&pool, "from", author).await;
    let to = match act {
        Act::TakeBack => from,
        Act::PlanApply => plans.target_group,
        Act::Restrict | Act::Regroup => fixture::verb_team_group(&pool, "to", author).await,
    };
    let (_, third) = fixture::seed_agent_with_group(&pool, "third").await;
    let other = fixture::seed_public_claim(&pool, author, "the other end").await;
    World {
        from_reader: a_reader_of(&pool, from, "from-reader").await,
        to_reader: a_reader_of(&pool, to, "to-reader").await,
        third_reader: a_reader_of(&pool, third, "third-reader").await,
        outsider: fixture::seed_agent_with_group(&pool, "outsider").await.0,
        plans,
        author,
        from,
        to,
        other,
        third,
        pool,
    }
}

async fn stamp(conn: &mut PgConnection, stamp: Option<(&Viewer, Uuid)>) {
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let (groups, writable, principal) = stamp.map_or_else(Default::default, |(v, agent)| {
        (
            csv(v.group_bind().expect("a scoped viewer")),
            csv(v.writable_groups()),
            agent.to_string(),
        )
    });
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(principal)
    .execute(conn)
    .await
    .expect("stamp the session");
}

/// The author's own act on `claim`, on the application role.
async fn author_act(w: &World, sql: &'static str, claim: Uuid) -> String {
    let viewer = Viewer::resolve(&w.pool, w.author).await.expect("viewer");
    let author = w.author;
    fixture::as_role(&w.pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, Some((&viewer, author))).await;
        let outcome = sqlx::query_scalar(sql)
            .bind(vec![claim])
            .fetch_one(&mut *conn)
            .await
            .expect("the author's act");
        stamp(&mut conn, None).await;
        (conn, outcome)
    })
    .await
}

/// Whether `agent` reads `link` on the application role.
async fn reads(w: &World, agent: Uuid, link: Uuid) -> bool {
    let viewer = Viewer::resolve(&w.pool, agent).await.expect("viewer");
    fixture::as_role(&w.pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, Some((&viewer, agent))).await;
        let seen = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM edges WHERE id = $1)")
            .bind(link)
            .fetch_one(&mut *conn)
            .await
            .expect("read the link");
        stamp(&mut conn, None).await;
        (conn, seen)
    })
    .await
}

/// A claim as it is before the act: public, or `from`'s for a regroup.
async fn claim(w: &World, act: Act, content: &str) -> Uuid {
    let id = fixture::seed_group_claim(&w.pool, w.author, w.from, content).await;
    if act != Act::Regroup {
        let sql = "SELECT outcome FROM public.epigraph_publicize_claims($1, 'test')";
        assert_eq!(author_act(w, sql, id).await, "publicized", "PREMISE");
    }
    id
}

/// An experiment on `claim`, its result, and an analysis that concludes on it.
async fn followers(w: &World, claim: Uuid) -> [(Uuid, &'static str); 3] {
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'p') RETURNING id",
    )
    .bind(claim)
    .bind(w.author)
    .fetch_one(&w.pool)
    .await
    .expect("seed the experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(experiment)
    .fetch_one(&w.pool)
    .await
    .expect("seed the result");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('t', 'x', $1, ARRAY[$2]) RETURNING id",
    )
    .bind(w.author)
    .bind(claim)
    .fetch_one(&w.pool)
    .await
    .expect("seed the analysis");
    [
        (experiment, "experiment"),
        (result, "experiment_result"),
        (analysis, "analysis"),
    ]
}

async fn link(w: &World, s: (Uuid, &str), t: (Uuid, &str), shape: Shape) -> Uuid {
    let declared = shape == Shape::ThirdDeclared;
    let sql = if declared {
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, $2, $3, $4, 'supports', 'group', $5) RETURNING id"
    } else {
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, 'supports') RETURNING id"
    };
    let mut q = sqlx::query_scalar(sql)
        .bind(s.0)
        .bind(s.1)
        .bind(t.0)
        .bind(t.1);
    if declared {
        q = q.bind(w.third);
    }
    let id: Uuid = q.fetch_one(&w.pool).await.expect("write the link");
    let set = match shape {
        Shape::Public => "visibility = 'public', co_owner_group_id = NULL".to_string(),
        Shape::ThirdUnrecorded => format!(
            "visibility = 'group', owner_group_id = '{}', co_owner_group_id = NULL, \
             declared_owner_group_id = NULL, declared_co_owner_group_id = NULL",
            w.third
        ),
        Shape::AsWritten | Shape::ThirdDeclared => return id,
    };
    // Past the triggers, which would put the meet of the ends back.
    let mut tx = w.pool.begin().await.expect("begin");
    for sql in [
        "SET LOCAL session_replication_role = replica".to_string(),
        format!("UPDATE edges SET {set} WHERE id = '{id}'"),
    ] {
        sqlx::raw_sql(&sql)
            .execute(&mut *tx)
            .await
            .expect("store the link as it is");
    }
    tx.commit().await.expect("commit");
    id
}

/// Every follower of `claim`, linked both ways with the other end.
async fn links(w: &World, claim: Uuid, shape: Shape) -> Vec<(String, Uuid)> {
    let mut out = Vec::new();
    for (id, ty) in followers(w, claim).await {
        let (node, other) = ((id, ty), (w.other, "claim"));
        out.push((format!("from the {ty}"), link(w, node, other, shape).await));
        out.push((format!("to the {ty}"), link(w, other, node, shape).await));
    }
    out
}

/// Run an operator command on `claim`: its exit code, and what it said.
async fn operator(w: &World, verb: &str, groups: &[&str], claim: Uuid) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("follower-links-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let ids = dir.join("ids");
    std::fs::write(&ids, claim.to_string()).expect("ids file");
    let out = Command::new(BIN)
        .arg(verb)
        .args(groups)
        .arg("--claims-file")
        .arg(&ids)
        .args(["--operator", &w.author.to_string()])
        .arg("--manifest-out")
        .arg(dir.join("manifest"))
        .args(["--apply", "--confirm-count", "1"])
        .args(["--ruling", "test ruling", "--reason", "test"])
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(
            "EPIGRAPH_OPERATOR_MAINTENANCE_DSN",
            fixture::database_url_for(&w.pool).await,
        )
        .output()
        .expect("spawn epigraph-operator");
    let _ = std::fs::remove_dir_all(&dir);
    let said = format!(
        "{verb}: {}\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().expect("an exit code"), said)
}

async fn tuple(w: &World, link: Uuid) -> (String, Uuid, Option<Uuid>) {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(link)
    .fetch_one(&w.pool)
    .await
    .expect("the link")
}

/// Every table's rows, whole, so that a held act is seen to write nothing.
async fn all_rows(w: &World) -> Vec<(String, i64, Option<String>)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT format('%I', relname) FROM pg_class \
          WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1",
    )
    .fetch_all(&w.pool)
    .await
    .expect("the tables");
    let mut out = Vec::new();
    for t in tables {
        let sql = format!(
            "SELECT count(*), md5(string_agg(x::text, E'\\n' ORDER BY x::text)) FROM public.{t} x"
        );
        let (n, digest) = sqlx::query_as(&sql)
            .fetch_one(&w.pool)
            .await
            .unwrap_or_else(|e| panic!("the rows of {t}: {e}"));
        out.push((t, n, digest));
    }
    out
}

/// Run `act` on `claim`; afterwards the claim is private to `w.to`, or, where the
/// act [holds](Act::holds) it, as it was.
async fn run(w: &World, act: Act, shape: Shape, claim: Uuid) {
    let was = fx::tenancy(&w.pool, claim).await;
    let rows = all_rows(w).await;
    let mut done = (0, String::new());
    let (from, to) = (w.from.to_string(), w.to.to_string());
    match act {
        Act::TakeBack => {
            let sql = "SELECT outcome FROM public.epigraph_narrow_claims($1, 'group', 'test')";
            assert_eq!(author_act(w, sql, claim).await, "narrowed");
        }
        Act::PlanApply => {
            let (plan, _) = fx::create_plan(&w.pool, &w.plans, &[claim]).await;
            let scoped = fx::scoped(&w.pool).await;
            fx::run_plan(&w.pool, &w.plans, &scoped, plan, "applying").await;
            assert_eq!(fx::plan_state(&w.pool, plan).await, "applied");
        }
        Act::Restrict => {
            // The author's team owns its public claim.
            let groups = ["--target-group", &to, "--allow-non-world-owner"];
            done = operator(w, "restrict-claims", &groups, claim).await;
        }
        Act::Regroup => {
            let groups = ["--source-group", &from, "--target-group", &to];
            done = operator(w, "regroup-claims", &groups, claim).await;
        }
    }
    let now = fx::tenancy(&w.pool, claim).await;
    if act.holds(shape) {
        // `restrict-claims` meets the link under its locks. `regroup-claims` holds the
        // claim in its plan, so the count to confirm is not the one it was given.
        let (code, named) = match act {
            Act::Restrict => (3, format!("HELD-UNDER-LOCK\t{claim}\t")),
            _ => (1, format!("HELD\t{claim}\t")),
        };
        assert_eq!(done.0, code, "{act:?}, {shape:?}: held\n{}", done.1);
        assert!(done.1.contains(&named), "{act:?}: {named}\n{}", done.1);
        assert_eq!(now, was, "{act:?}: it stays");
        let changed: Vec<_> = std::iter::zip(rows, all_rows(w).await)
            .filter(|(a, b)| a != b)
            .collect();
        assert!(changed.is_empty(), "{act:?}: nothing written: {changed:?}");
    } else {
        assert_eq!(done.0, 0, "{act:?}, {shape:?}: done\n{}", done.1);
        assert_eq!(now, ("group".to_string(), w.to), "{act:?}: it moved");
    }
}

/// A link that was as open as its claim is, after `act`, the new group's alone.
async fn an_open_link_follows(pool: PgPool, act: Act, shape: Shape) {
    let w = world(pool, act).await;
    let claim = claim(&w, act, "the claim").await;
    let links = links(&w, claim, shape).await;
    let open = act != Act::Regroup;
    for (what, id) in &links {
        let is = tuple(&w, *id).await;
        assert_eq!(
            reads(&w, w.outsider, *id).await,
            open,
            "PREMISE: {what} {is:?}"
        );
        assert!(
            reads(&w, w.from_reader, *id).await,
            "PREMISE: {what} {is:?}, from {}",
            w.from
        );
    }

    run(&w, act, shape, claim).await;
    let mut wrong = Vec::new();
    for (what, id) in &links {
        if reads(&w, w.outsider, *id).await {
            wrong.push(format!("{what}: an outsider reads it"));
        }
        if w.from != w.to && reads(&w, w.from_reader, *id).await {
            wrong.push(format!("{what}: the group it left reads it"));
        }
        if !reads(&w, w.to_reader, *id).await {
            wrong.push(format!("{what}: the claim's group does not read it"));
        }
    }
    assert!(wrong.is_empty(), "{act:?}, {shape:?}: {wrong:#?}");
}

/// A claim with a public link to a follower of it stays where it is.
async fn a_public_link_holds_the_claim(pool: PgPool, act: Act, shape: Shape) {
    let w = world(pool, act).await;
    let claim = claim(&w, act, "the claim").await;
    let links = links(&w, claim, shape).await;
    let mut before = Vec::new();
    for (what, id) in &links {
        before.push(tuple(&w, *id).await);
        assert_eq!(before[before.len() - 1].0, "public", "PREMISE: {what}");
    }

    run(&w, act, shape, claim).await;
    for ((what, id), was) in links.iter().zip(before) {
        assert_eq!(tuple(&w, *id).await, was, "{what}");
    }
}

/// A link that is private to a third group reaches nobody else through `act`.
async fn a_third_groups_link_stays(pool: PgPool, act: Act, shape: Shape) {
    let w = world(pool, act).await;
    let claim = claim(&w, act, "the claim").await;
    let links = links(&w, claim, shape).await;
    let others = [
        (w.outsider, "an outsider"),
        (w.from_reader, "the group the claim was of"),
        (w.to_reader, "the claim's group"),
        (w.author, "the claim's author"),
    ];
    for (what, id) in &links {
        for (agent, who) in others {
            assert!(!reads(&w, agent, *id).await, "PREMISE: {who}, {what}");
        }
    }
    // A declared link of a private claim asks for both groups.
    if act != Act::Regroup || shape == Shape::ThirdUnrecorded {
        for (what, id) in &links {
            assert!(reads(&w, w.third_reader, *id).await, "PREMISE: {what}");
        }
    }

    run(&w, act, shape, claim).await;
    let mut wrong = Vec::new();
    for (what, id) in &links {
        for (agent, who) in others {
            if reads(&w, agent, *id).await {
                wrong.push(format!("{what}: {who} reads it"));
            }
        }
    }
    assert!(wrong.is_empty(), "{act:?}, {shape:?}: {wrong:#?}");
}

macro_rules! cases {
    ($($name:ident: $check:ident($act:ident, $shape:ident);)*) => {$(
        #[sqlx::test(migrations = "../../migrations")]
        async fn $name(pool: PgPool) {
            $check(pool, Act::$act, Shape::$shape).await;
        }
    )*};
}

cases! {
    a_public_link_after_a_take_back: an_open_link_follows(TakeBack, AsWritten);
    a_public_link_after_a_plan_apply: an_open_link_follows(PlanApply, AsWritten);
    a_public_link_after_a_restrict: an_open_link_follows(Restrict, AsWritten);
    a_public_link_stops_a_regroup: a_public_link_holds_the_claim(Regroup, Public);
    a_link_after_a_regroup: an_open_link_follows(Regroup, AsWritten);
    a_third_groups_declared_link_after_a_take_back: a_third_groups_link_stays(TakeBack, ThirdDeclared);
    a_third_groups_declared_link_after_a_plan_apply: a_third_groups_link_stays(PlanApply, ThirdDeclared);
    a_third_groups_declared_link_after_a_restrict: a_third_groups_link_stays(Restrict, ThirdDeclared);
    a_third_groups_declared_link_after_a_regroup: a_third_groups_link_stays(Regroup, ThirdDeclared);
    a_third_groups_unrecorded_link_after_a_take_back: a_third_groups_link_stays(TakeBack, ThirdUnrecorded);
    a_third_groups_unrecorded_link_after_a_plan_apply: a_third_groups_link_stays(PlanApply, ThirdUnrecorded);
    a_third_groups_unrecorded_link_after_a_restrict: a_third_groups_link_stays(Restrict, ThirdUnrecorded);
    a_third_groups_unrecorded_link_after_a_regroup: a_third_groups_link_stays(Regroup, ThirdUnrecorded);
}
