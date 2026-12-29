//! Migration 546: what becomes of a link when one of its ends moves.
//!
//! * The links of a moved claim are met with the pair of an analysis,
//!   experiment or result at their other end, and so are the links of an
//!   analysis that concludes on the moved claim, of an experiment whose
//!   hypothesis it is, and of that experiment's results.
//! * A publish makes a link from a claim or a workflow public when the person
//!   who publishes, or the person who stated the link, writes for the group of
//!   its source. Otherwise the link keeps its private tuple.
//! * `docs/runbooks/546-undo.sql` restores the catalog below 546, and both files
//!   refuse (55000) over a body they do not know.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::borrow::Cow;

use epigraph_db::visibility::Viewer;
use sqlx::migrate::Migrator;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// `(visibility, owner, co-owner)`.
type Tuple = (String, Uuid, Option<Uuid>);

fn public_of(group: Uuid) -> Tuple {
    ("public".into(), group, None)
}

fn private_to(group: Uuid) -> Tuple {
    ("group".into(), group, None)
}

async fn tuple(pool: &PgPool, edge: Uuid) -> Tuple {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("the link")
}

async fn insert_edge(
    conn: &mut PgConnection,
    source: (Uuid, &str),
    target: (Uuid, &str),
    relationship: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .bind(relationship)
    .execute(conn)
    .await
    .expect("write the link");
    id
}

/// A link written with no principal, as a maintenance writer does.
async fn seeded_edge(pool: &PgPool, s: (Uuid, &str), t: (Uuid, &str), rel: &str) -> Uuid {
    let mut conn = pool.acquire().await.expect("acquire");
    insert_edge(&mut conn, s, t, rel).await
}

async fn stamp(conn: &mut PgConnection, viewer: Option<&Viewer>, agent: Uuid) {
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let (groups, writable, principal) = viewer.map_or_else(Default::default, |v| {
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

/// A link `agent` writes on the application role.
async fn stated_by(pool: &PgPool, agent: Uuid, s: (Uuid, &str), t: (Uuid, &str)) -> Uuid {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let (s, t) = ((s.0, s.1.to_string()), (t.0, t.1.to_string()));
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, Some(&viewer), agent).await;
        let id = insert_edge(&mut conn, (s.0, &s.1), (t.0, &t.1), "supports").await;
        stamp(&mut conn, None, agent).await;
        (conn, id)
    })
    .await
}

/// `agent` publishes `claim` with the product act on the application role.
/// Returns the number of links the audit event says it widened.
async fn publish(pool: &PgPool, agent: Uuid, claim: Uuid) -> i64 {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let outcome: String = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, Some(&viewer), agent).await;
        let out = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_publicize_claims(ARRAY[$1], 'test')",
        )
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .expect("the act");
        stamp(&mut conn, None, agent).await;
        (conn, out)
    })
    .await;
    assert_eq!(outcome, "publicized");
    sqlx::query_scalar(
        "SELECT (details ->> 'edges_widened')::bigint FROM security_events \
          WHERE event_type = 'claim.publicized' \
            AND details -> 'claim_ids' @> jsonb_build_array($1::uuid)",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the audit event")
}

/// Set a claim's visibility as a maintenance re-tenant does.
async fn set_visibility(pool: &PgPool, claim: Uuid, visibility: &str) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query("UPDATE claims SET visibility = $2 WHERE id = $1")
        .bind(claim)
        .bind(visibility)
        .execute(&mut *tx)
        .await
        .expect("re-tenant the claim");
    tx.commit().await.expect("commit");
}

async fn public_claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = fixture::seed_group_claim(pool, agent, group, content).await;
    set_visibility(pool, id, "public").await;
    id
}

// ===========================================================================
// 1. A publish and the group that states the link
// ===========================================================================

/// Two teams. The first has a public claim; the second has a private one that
/// its own admin publishes.
struct Teams {
    first: Uuid,
    first_writer: Uuid,
    first_reader: Uuid,
    second: Uuid,
    second_admin: Uuid,
    source: Uuid,
}

async fn teams(pool: &PgPool) -> Teams {
    let (first_admin, _) = fixture::seed_human_operator(pool, "546-first").await;
    let (first_writer, _) = fixture::seed_human_operator(pool, "546-writer").await;
    let (first_reader, _) = fixture::seed_human_operator(pool, "546-reader").await;
    let (second_admin, _) = fixture::seed_human_operator(pool, "546-second").await;
    let first = fixture::verb_team_group(pool, "546 first", first_admin).await;
    let second = fixture::verb_team_group(pool, "546 second", second_admin).await;
    fixture::verb_team_group_add(pool, first, first_writer, "writer").await;
    fixture::verb_team_group_add(pool, first, first_reader, "reader").await;
    // Everybody who states a link here can read and write the second team.
    fixture::verb_team_group_add(pool, second, first_writer, "writer").await;
    fixture::verb_team_group_add(pool, second, first_reader, "writer").await;
    Teams {
        first,
        first_writer,
        first_reader,
        second,
        second_admin,
        source: public_claim_of(pool, first_admin, first, "546 the first team's claim").await,
    }
}

impl Teams {
    async fn draft(&self, pool: &PgPool, content: &str) -> Uuid {
        fixture::seed_group_claim(pool, self.second_admin, self.second, content).await
    }
}

/// Remove `agent` from the team `group`, as the maintenance role.
async fn team_group_remove(pool: &PgPool, group: Uuid, agent: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query("SELECT * FROM public.epigraph_team_group_remove_member($1, $2, $3)")
            .bind(group)
            .bind(agent)
            .bind("546 test")
            .execute(&mut *conn)
            .await;
        (conn, r)
    })
    .await
    .expect("the maintenance role removes the team member");
}

/// Neither who published nor who stated the link writes for the source's team:
/// the claim is public, the link stays as it was, and the audit event does not
/// count it. The team can still state the link itself.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publish_leaves_a_link_its_source_team_did_not_state(pool: PgPool) {
    let t = teams(&pool).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let by_second = stated_by(&pool, t.second_admin, (t.source, "claim"), (draft, "claim")).await;
    let unrecorded = seeded_edge(&pool, (t.source, "claim"), (draft, "claim"), "contradicts").await;
    for edge in [by_second, unrecorded] {
        assert_eq!(tuple(&pool, edge).await, private_to(t.second), "PREMISE");
    }

    assert_eq!(publish(&pool, t.second_admin, draft).await, 0);
    for edge in [by_second, unrecorded] {
        assert_eq!(tuple(&pool, edge).await, private_to(t.second));
    }

    let own = stated_by(&pool, t.first_writer, (t.source, "claim"), (draft, "claim")).await;
    assert_eq!(tuple(&pool, own).await, public_of(t.first));
}

/// A reader of the source's team states nothing for it, whether they wrote the
/// link or publish its target, and neither does a writer who has left it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_and_a_former_writer_state_nothing_for_the_source_team(pool: PgPool) {
    let t = teams(&pool).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let mut edges = Vec::new();
    for agent in [t.first_reader, t.first_writer] {
        edges.push(stated_by(&pool, agent, (t.source, "claim"), (draft, "claim")).await);
    }
    team_group_remove(&pool, t.first, t.first_writer).await;
    fixture::verb_team_group_add(&pool, t.first, t.second_admin, "reader").await;

    assert_eq!(publish(&pool, t.second_admin, draft).await, 0);
    for edge in edges {
        assert_eq!(tuple(&pool, edge).await, private_to(t.second));
    }
}

/// A link that a writer of the source's team stated becomes public with the
/// claim, whoever publishes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_the_source_team_stated_is_published_with_its_target(pool: PgPool) {
    let t = teams(&pool).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let edge = stated_by(&pool, t.first_writer, (t.source, "claim"), (draft, "claim")).await;
    assert_eq!(tuple(&pool, edge).await, private_to(t.second), "PREMISE");

    assert_eq!(publish(&pool, t.second_admin, draft).await, 1);
    assert_eq!(tuple(&pool, edge).await, public_of(t.first));
}

/// An agent states a link for the teams its live human operator writes, as it
/// may insert one there (392). Not for a team the operator only reads, nor once
/// its link to the operator is retired.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_states_a_link_for_its_operators_team(pool: PgPool) {
    let t = teams(&pool).await;
    // `(operator, may the link be published)`; the agent holds no row in the
    // operator's personal group, so its links carry its own.
    for (operator, retired, public) in [
        (t.first_writer, false, true),
        (t.first_reader, false, false),
        (t.first_writer, true, false),
    ] {
        let (agent, own) = agent_of(&pool, operator).await;
        fixture::verb_team_group_add(&pool, t.second, agent, "writer").await;
        let draft = t.draft(&pool, &format!("546 draft {agent}")).await;
        let edge = stated_by(&pool, agent, (t.source, "claim"), (draft, "claim")).await;
        let writer: Option<Uuid> =
            sqlx::query_scalar("SELECT writer_group_id FROM edges WHERE id = $1")
                .bind(edge)
                .fetch_one(&pool)
                .await
                .expect("the link's writer");
        assert_eq!(writer, Some(own), "PREMISE");
        if retired {
            sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
                .bind(agent)
                .execute(&pool)
                .await
                .expect("retire the link to the operator");
        }
        publish(&pool, t.second_admin, draft).await;
        let want = if public {
            public_of(t.first)
        } else {
            private_to(t.second)
        };
        assert_eq!(tuple(&pool, edge).await, want, "retired: {retired}");
    }
}

/// The operator's writes carry its agent under 392's conditions, each of them:
/// a live registered person, an agent that is not one, an active team, and
/// READ COMMITTED.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operators_team_carries_its_agent_under_392s_conditions(pool: PgPool) {
    let t = teams(&pool).await;
    // The registration is not given back, so its case is the last.
    for case in [
        "all", "agent", "personal", "snapshot", "inactive", "operator",
    ] {
        let (agent, own) = agent_of(&pool, t.first_writer).await;
        let (mut owner, mut source) = (t.first, t.source);
        if case == "personal" {
            owner = sqlx::query_scalar(
                "SELECT id FROM groups WHERE kind = 'personal' AND created_by_agent_id = $1",
            )
            .bind(t.first_writer)
            .fetch_one(&pool)
            .await
            .expect("the operator's own group");
            source = public_claim_of(&pool, t.first_writer, owner, "546 the operator's").await;
        }
        let draft = t.draft(&pool, &format!("546 draft {case}")).await;
        let edge = seeded_edge(&pool, (source, "claim"), (draft, "claim"), "supports").await;
        record_writer(&pool, edge, own).await;
        let change = match case {
            "operator" => Some((
                "UPDATE human_operators SET revoked_at = now(), revoked_by = 'test', \
                        revoked_reason = '546 test' WHERE agent_id = $1",
                t.first_writer,
            )),
            "inactive" => Some((
                "UPDATE groups SET status = 'suspended' WHERE id = $1",
                t.first,
            )),
            _ => None,
        };
        if let Some((sql, id)) = change {
            let done = sqlx::query(sql).bind(id).execute(&pool).await;
            assert_eq!(done.expect("end the condition").rows_affected(), 1);
        }
        if case == "agent" {
            fixture::make_human_operator(&pool, agent).await;
        }
        let mut tx = pool.begin().await.expect("begin");
        if case == "snapshot" {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *tx)
                .await
                .expect("the level");
        }
        widen_in(&mut tx, t.second_admin, edge, owner).await;
        tx.commit().await.expect("commit");
        let want = if case == "all" {
            public_of(owner)
        } else {
            private_to(t.second)
        };
        assert_eq!(tuple(&pool, edge).await, want, "{case}");
        sqlx::query("UPDATE groups SET status = 'active' WHERE id = $1")
            .bind(t.first)
            .execute(&pool)
            .await
            .expect("the team is active again");
    }
}

async fn arm_agent_scopes(pool: &PgPool, armed: bool) {
    sqlx::query(
        "UPDATE agent_scope_arming SET armed = $1, changed_at = now(), \
                changed_by = session_user, reason = '546 test'",
    )
    .bind(armed)
    .execute(pool)
    .await
    .expect("move the switch");
}

/// Declare a scope whose window opens and closes these seconds from now.
async fn declare_scope(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    class: &str,
    from: f64,
    to: Option<f64>,
) -> Uuid {
    sqlx::query_scalar(
        "SELECT public.epigraph_agent_scope_grant($1, $2, $3, '546 test', \
                now() + make_interval(secs => $4), now() + make_interval(secs => $5), NULL)",
    )
    .bind(agent)
    .bind(group)
    .bind(class)
    .bind(from)
    .bind(to)
    .fetch_one(pool)
    .await
    .expect("declare a scope")
}

async fn record_writer(pool: &PgPool, edge: Uuid, group: Uuid) {
    sqlx::query("UPDATE edges SET writer_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(group)
        .execute(pool)
        .await
        .expect("record the writer");
}

/// An agent of `operator`, and its personal group.
async fn agent_of(pool: &PgPool, operator: Uuid) -> (Uuid, Uuid) {
    let (agent, own) =
        fixture::seed_agent_with_group(pool, &format!("546-op-{}", Uuid::new_v4())).await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) \
         SELECT $1, $2, g.id FROM groups g \
          WHERE g.kind = 'personal' AND g.created_by_agent_id = $2 LIMIT 1",
    )
    .bind(agent)
    .bind(operator)
    .execute(pool)
    .await
    .expect("link the agent to its operator");
    (agent, own)
}

/// While agent scopes are armed, an agent writes for a team only with a live
/// `edge_write` scope there: as the one who stated the link and as the one who
/// publishes, through its operator and through a membership of its own.
/// Disarmed, no scope is asked.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_needs_its_declared_scope_while_scopes_are_armed(pool: PgPool) {
    let t = teams(&pool).await;
    for armed in [false, true] {
        arm_agent_scopes(&pool, armed).await;
        for own_membership in [false, true] {
            for publishes in [false, true] {
                for scope in [
                    "none", "live", "expired", "revoked", "future", "class", "group",
                ] {
                    // Through the operator: the first team's claim. By a
                    // membership of its own: a claim of the agent's own group,
                    // which its operator is no member of.
                    let (agent, own) = agent_of(&pool, t.first_writer).await;
                    let (owner, source) = if own_membership {
                        let claim = public_claim_of(&pool, agent, own, "546 its claim").await;
                        (own, claim)
                    } else {
                        (t.first, t.source)
                    };
                    let (group, class, from, to) = match scope {
                        "expired" => (owner, "edge_write", -30.0, Some(-10.0)),
                        "future" => (owner, "edge_write", 3600.0, None),
                        "class" => (owner, "evidence_write", 0.0, None),
                        "group" => (t.second, "edge_write", 0.0, None),
                        _ => (owner, "edge_write", 0.0, Some(3600.0)),
                    };
                    if scope != "none" {
                        let id = declare_scope(&pool, agent, group, class, from, to).await;
                        if scope == "revoked" {
                            sqlx::query("SELECT public.epigraph_agent_scope_revoke($1, 'test')")
                                .bind(id)
                                .execute(&pool)
                                .await
                                .expect("revoke the scope");
                        }
                    }
                    let draft = t.draft(&pool, &format!("546 draft {agent}")).await;
                    let edge =
                        seeded_edge(&pool, (source, "claim"), (draft, "claim"), "supports").await;
                    let actor = if publishes {
                        agent
                    } else {
                        record_writer(&pool, edge, own).await;
                        t.second_admin
                    };
                    widen_as(&pool, actor, edge, owner).await;
                    let want = if !armed || scope == "live" {
                        public_of(owner)
                    } else {
                        private_to(t.second)
                    };
                    assert_eq!(
                        tuple(&pool, edge).await,
                        want,
                        "armed {armed}, own membership {own_membership}, publishes {publishes}, \
                         scope {scope}"
                    );
                }
            }
        }
    }
}

/// A scope is read under READ COMMITTED only (370): under an older snapshot a
/// revoked one would still look live.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_scope_is_read_under_read_committed(pool: PgPool) {
    let t = teams(&pool).await;
    let (agent, own) = agent_of(&pool, t.first_writer).await;
    let its_claim = public_claim_of(&pool, agent, own, "546 its claim").await;
    declare_scope(&pool, agent, own, "edge_write", 0.0, None).await;
    arm_agent_scopes(&pool, true).await;
    for (actor, source, owner, want) in [
        (agent, its_claim, own, private_to(t.second)),
        (t.first_writer, t.source, t.first, public_of(t.first)),
    ] {
        let draft = t.draft(&pool, &format!("546 draft {actor}")).await;
        let edge = seeded_edge(&pool, (source, "claim"), (draft, "claim"), "supports").await;
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await
            .expect("the level");
        widen_in(&mut tx, actor, edge, owner).await;
        tx.commit().await.expect("commit");
        assert_eq!(tuple(&pool, edge).await, want);
    }
}

/// A person is never asked for an agent's scope: not one who stated the link,
/// nor one who publishes, and neither is a catalogued role node.
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_is_not_held_by_agent_scopes(pool: PgPool) {
    let t = teams(&pool).await;
    arm_agent_scopes(&pool, true).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let stated = stated_by(&pool, t.first_writer, (t.source, "claim"), (draft, "claim")).await;
    assert_eq!(tuple(&pool, stated).await, private_to(t.second), "PREMISE");
    assert_eq!(publish(&pool, t.second_admin, draft).await, 1);
    assert_eq!(tuple(&pool, stated).await, public_of(t.first));

    fixture::verb_team_group_add(&pool, t.first, t.second_admin, "writer").await;
    let other = t.draft(&pool, "546 another draft").await;
    let unrecorded = seeded_edge(&pool, (t.source, "claim"), (other, "claim"), "supports").await;
    assert_eq!(publish(&pool, t.second_admin, other).await, 1);
    assert_eq!(tuple(&pool, unrecorded).await, public_of(t.first));

    let node: Uuid = sqlx::query_scalar(
        "SELECT role_node_id FROM platform_roles WHERE role_node_id IS NOT NULL \
          ORDER BY key LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("a role node");
    let (_, group) = fixture::seed_agent_with_group(&pool, "546-node").await;
    fixture::seed_membership(&pool, node, group, "writer").await;
    let third = t.draft(&pool, "546 a third draft").await;
    let edge = seeded_edge(&pool, (t.source, "claim"), (third, "claim"), "supports").await;
    widen_as(&pool, node, edge, group).await;
    assert_eq!(tuple(&pool, edge).await, public_of(group));
}

/// The person who publishes writes for the source's team as well: the link
/// becomes public although its writer is not recorded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publisher_who_writes_for_the_source_team_publishes_its_link(pool: PgPool) {
    let t = teams(&pool).await;
    fixture::verb_team_group_add(&pool, t.first, t.second_admin, "writer").await;
    let draft = t.draft(&pool, "546 a draft").await;
    let edge = seeded_edge(&pool, (t.source, "claim"), (draft, "claim"), "supports").await;
    assert_eq!(tuple(&pool, edge).await, private_to(t.second), "PREMISE");

    assert_eq!(publish(&pool, t.second_admin, draft).await, 1);
    assert_eq!(tuple(&pool, edge).await, public_of(t.first));
}

/// The same question for a workflow's link, and none for a link whose source
/// the world owns (it has no team) or for a session without a principal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_link_is_asked_and_a_world_link_and_maintenance_are_not(pool: PgPool) {
    let t = teams(&pool).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id) \
         VALUES ($1, $1::text, 0, 'g', 'public', $2)",
    )
    .bind(workflow)
    .bind(t.first)
    .execute(&pool)
    .await
    .expect("seed the workflow");
    let world = fixture::seed_public_claim(&pool, t.second_admin, "546 a world claim").await;
    let plan = seeded_edge(&pool, (workflow, "workflow"), (draft, "claim"), "executes").await;
    let ownerless = seeded_edge(&pool, (world, "claim"), (draft, "claim"), "supports").await;
    for edge in [plan, ownerless] {
        assert_eq!(tuple(&pool, edge).await, private_to(t.second), "PREMISE");
    }

    assert_eq!(publish(&pool, t.second_admin, draft).await, 1);
    assert_eq!(tuple(&pool, plan).await, private_to(t.second));
    assert_eq!(tuple(&pool, ownerless).await, public_of(Uuid::nil()));

    // No principal: what a plan's revert and an operator's repair run as.
    sqlx::query("UPDATE edges SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(plan)
        .bind(t.first)
        .execute(&pool)
        .await
        .expect("a maintenance statement");
    assert_eq!(tuple(&pool, plan).await, public_of(t.first));
}

/// An update that also asks for something else is stored, all but the widening.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_link_keeps_the_rest_of_the_update(pool: PgPool) {
    let t = teams(&pool).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let edge = seeded_edge(&pool, (t.source, "claim"), (draft, "claim"), "supports").await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(t.second_admin.to_string())
        .execute(&mut *tx)
        .await
        .expect("stamp");
    let written = sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, \
                          properties = '{\"note\": \"kept\"}' WHERE id = $1",
    )
    .bind(edge)
    .bind(t.first)
    .execute(&mut *tx)
    .await
    .expect("the update")
    .rows_affected();
    tx.commit().await.expect("commit");
    assert_eq!(written, 1);
    assert_eq!(tuple(&pool, edge).await, private_to(t.second));
    let note: Option<String> =
        sqlx::query_scalar("SELECT properties ->> 'note' FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("read");
    assert_eq!(note.as_deref(), Some("kept"));
}

/// What a publish by `agent` asks for one link: public, and `owner`'s. Clears
/// the declaration as well when there is one.
async fn widen_as(pool: &PgPool, agent: Uuid, edge: Uuid, owner: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    widen_in(&mut tx, agent, edge, owner).await;
    tx.commit().await.expect("commit");
}

async fn widen_in(conn: &mut PgConnection, agent: Uuid, edge: Uuid, owner: Uuid) {
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(agent.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL, \
                          declared_owner_group_id = NULL, declared_co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(owner)
    .execute(&mut *conn)
    .await
    .expect("the update");
}

/// A link to a workflow is asked like one to a claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_to_a_workflow_is_asked_too(pool: PgPool) {
    let t = teams(&pool).await;
    let plan = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id) \
         VALUES ($1, $1::text, 0, 'g', 'group', $2)",
    )
    .bind(plan)
    .bind(t.second)
    .execute(&pool)
    .await
    .expect("seed the workflow");
    let edge = seeded_edge(&pool, (t.source, "claim"), (plan, "workflow"), "supports").await;
    assert_eq!(tuple(&pool, edge).await, private_to(t.second), "PREMISE");

    widen_as(&pool, t.second_admin, edge, t.first).await;
    assert_eq!(tuple(&pool, edge).await, private_to(t.second));
}

/// The writer of a link is a person: a team in that place states nothing for
/// the one who founded it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_as_the_writer_does_not_stand_for_its_founder(pool: PgPool) {
    let t = teams(&pool).await;
    let founded = fixture::verb_team_group(&pool, "546 founded", t.first_writer).await;
    let draft = t.draft(&pool, "546 a draft").await;
    let edge = seeded_edge(&pool, (t.source, "claim"), (draft, "claim"), "supports").await;
    sqlx::query("UPDATE edges SET writer_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(founded)
        .execute(&pool)
        .await
        .expect("record a team as the writer");

    widen_as(&pool, t.second_admin, edge, t.first).await;
    assert_eq!(tuple(&pool, edge).await, private_to(t.second));
}

/// A declared link was private because somebody declared it so, not because of
/// its ends. Taking the declaration back is not a publish, and is not asked.
#[sqlx::test(migrations = "../../migrations")]
async fn taking_a_declaration_back_is_not_asked(pool: PgPool) {
    let t = teams(&pool).await;
    let target = public_claim_of(&pool, t.second_admin, t.second, "546 public target").await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', 'group', $3) RETURNING id",
    )
    .bind(t.source)
    .bind(target)
    .bind(t.second)
    .fetch_one(&pool)
    .await
    .expect("declare the link");
    let declared: Option<Uuid> =
        sqlx::query_scalar("SELECT declared_owner_group_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("read");
    assert_eq!(declared, Some(t.second), "PREMISE");

    widen_as(&pool, t.second_admin, edge, t.first).await;
    assert_eq!(tuple(&pool, edge).await, public_of(t.first));
}

// ===========================================================================
// 2. An analysis, an experiment and a result at the end of a link
// ===========================================================================

/// Which of `edges` an outsider reads on the application role.
async fn read_by_an_outsider(pool: &PgPool, edges: &[Uuid]) -> Vec<Uuid> {
    let (outsider, _) =
        fixture::seed_agent_with_group(pool, &format!("546-out-{}", Uuid::new_v4())).await;
    let viewer = Viewer::resolve(pool, outsider).await.expect("viewer");
    let edges = edges.to_vec();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, Some(&viewer), outsider).await;
        let seen = sqlx::query_scalar("SELECT id FROM edges WHERE id = ANY($1) ORDER BY id")
            .bind(&edges)
            .fetch_all(&mut *conn)
            .await
            .expect("read the links");
        stamp(&mut conn, None, outsider).await;
        (conn, seen)
    })
    .await
}

/// The hypothesis moves, and its experiment and result with it: so do their
/// links to anything else, either way round, and an outsider reads none of them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_links_of_an_experiment_and_its_results_follow_the_hypothesis(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "546-author").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let hypothesis = public_claim_of(&pool, author, group, "546 hypothesis").await;
    let other = public_claim_of(&pool, author, group, "546 other").await;
    let (x, r) = experiment(&pool, author, hypothesis).await;
    let (x2, r2) = experiment(&pool, author, other).await;
    let a = analysis(&pool, author, &[other]).await;
    let mut links = Vec::new();
    for (s, t) in [
        ((x, "experiment"), (other, "claim")),
        ((other, "claim"), (x, "experiment")),
        ((r, "experiment_result"), (x, "experiment")),
        ((r, "experiment_result"), (other, "claim")),
        ((a, "analysis"), (r, "experiment_result")),
    ] {
        links.push(seeded_edge(&pool, s, t, "supports").await);
    }
    links.sort();
    let untouched = [
        seeded_edge(&pool, (x2, "experiment"), (other, "claim"), "supports").await,
        seeded_edge(
            &pool,
            (r2, "experiment_result"),
            (x2, "experiment"),
            "supports",
        )
        .await,
    ];
    assert_eq!(read_by_an_outsider(&pool, &links).await, links, "PREMISE");

    set_visibility(&pool, hypothesis, "group").await;
    assert!(read_by_an_outsider(&pool, &links).await.is_empty());
    for e in links {
        assert_eq!(tuple(&pool, e).await, private_to(group));
    }
    assert_eq!(read_by_an_outsider(&pool, &untouched).await.len(), 2);
}

/// An experiment on `hypothesis`, and one result of it.
async fn experiment(pool: &PgPool, agent: Uuid, hypothesis: Uuid) -> (Uuid, Uuid) {
    let x: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'p') RETURNING id",
    )
    .bind(hypothesis)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed the experiment");
    let r = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(x)
    .fetch_one(pool)
    .await
    .expect("seed the result");
    (x, r)
}

async fn analysis(pool: &PgPool, agent: Uuid, claims: &[Uuid]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('t', 'x', $1, $2) RETURNING id",
    )
    .bind(agent)
    .bind(claims)
    .fetch_one(pool)
    .await
    .expect("seed the analysis")
}

/// One of two conclusions moves to another group. Every link of the analysis is
/// met with the pair the analysis has afterwards: the one to the moved claim,
/// the one to the other conclusion, and the one from its evidence.
#[sqlx::test(migrations = "../../migrations")]
async fn the_links_of_an_analysis_follow_it_when_a_conclusion_moves(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "546-author").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "546-third").await;
    let moved = public_claim_of(&pool, author, group, "546 moved").await;
    let other = public_claim_of(&pool, author, group, "546 other").await;
    let evidence: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
         VALUES ($1, 'observation', sha256('546'::bytea)) RETURNING id",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .expect("seed the evidence");
    let a = analysis(&pool, author, &[moved, other]).await;
    let to_moved = seeded_edge(&pool, (a, "analysis"), (moved, "claim"), "concludes").await;
    let to_other = seeded_edge(&pool, (a, "analysis"), (other, "claim"), "concludes").await;
    let from_evidence = seeded_edge(
        &pool,
        (evidence, "evidence"),
        (a, "analysis"),
        "interpreted_by",
    )
    .await;
    for e in [to_moved, to_other, from_evidence] {
        assert_eq!(tuple(&pool, e).await.0, "public", "PREMISE");
    }

    set_visibility(&pool, moved, "group").await;
    for e in [to_moved, to_other, from_evidence] {
        assert_eq!(
            tuple(&pool, e).await,
            private_to(group),
            "the analysis's group"
        );
    }

    // The other conclusion goes to a third group. The analysis is now private to
    // its author's own group (472), and the third group alone reads neither link.
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(other)
        .bind(third)
        .execute(&pool)
        .await
        .expect("move the other conclusion");
    let pair: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM analyses WHERE id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .expect("the analysis");
    assert_eq!(pair, ("group".to_string(), group), "PREMISE");
    assert_eq!(
        tuple(&pool, to_other).await,
        ("group".to_string(), group, Some(third)),
        "read by who reads both ends"
    );
    assert_eq!(tuple(&pool, to_moved).await, private_to(group));
}

/// An experiment's and a result's link to a claim that is not the hypothesis:
/// the claim moves, and the link is met with the pair of the experiment, on
/// either side.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_of_an_experiment_or_result_is_met_with_its_pair(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "546-author").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "546-third").await;
    let hypothesis = fixture::seed_group_claim(&pool, author, group, "546 hypothesis").await;
    let sample = public_claim_of(&pool, author, group, "546 sample").await;
    let (x, r) = experiment(&pool, author, hypothesis).await;
    let links = [
        seeded_edge(&pool, (x, "experiment"), (sample, "claim"), "supports").await,
        seeded_edge(&pool, (sample, "claim"), (x, "experiment"), "supports").await,
        seeded_edge(
            &pool,
            (r, "experiment_result"),
            (sample, "claim"),
            "supports",
        )
        .await,
        seeded_edge(
            &pool,
            (sample, "claim"),
            (r, "experiment_result"),
            "supports",
        )
        .await,
    ];
    for e in links {
        assert_eq!(tuple(&pool, e).await, private_to(group), "PREMISE");
    }

    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(sample)
        .bind(third)
        .execute(&pool)
        .await
        .expect("move the sample");
    for e in links {
        let (visibility, owner, co) = tuple(&pool, e).await;
        assert_eq!(visibility, "group");
        let mut readers = [Some(owner), co];
        readers.sort();
        let mut want = [Some(group), Some(third)];
        want.sort();
        assert_eq!(readers, want, "both groups are asked");
    }
}

// ===========================================================================
// 3. A private link that is not on the meet of its ends, with no declaration
// ===========================================================================

/// The reserved group without members.
const NOBODY: Uuid = Uuid::from_u128(0xdead);

/// A private link with no declaration, as an older row may stand: written past
/// the triggers, which would record one.
async fn undeclared_link(
    pool: &PgPool,
    s: (Uuid, &str),
    t: (Uuid, &str),
    pair: (Uuid, Option<Uuid>),
) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, $2, $3, $4, 'supports', 'group', $5, $6) RETURNING id",
    )
    .bind(s.0)
    .bind(s.1)
    .bind(t.0)
    .bind(t.1)
    .bind(pair.0)
    .bind(pair.1)
    .fetch_one(&mut *tx)
    .await
    .expect("the older tuple");
    tx.commit().await.expect("commit");
    id
}

/// The groups a reader needs, all of them. Empty for a public link.
fn needs(t: &Tuple) -> Vec<Uuid> {
    let mut g: Vec<Uuid> = if t.0 == "public" {
        Vec::new()
    } else {
        std::iter::once(t.1).chain(t.2).collect()
    };
    g.sort();
    g
}

fn all_of(groups: &[Uuid]) -> Vec<Uuid> {
    let mut g = groups.to_vec();
    g.sort();
    g
}

/// The claim that moves, what follows it, and a link from and to each of them.
struct Around {
    /// `(the case, the link)`.
    links: Vec<(String, Uuid)>,
}

/// `claim` with its evidence, experiment, result and analysis, and a link with
/// the tuple `pair` between each of them and `far`, both ways round; and from
/// the last three to the claim's own evidence.
async fn around(
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
    far: Uuid,
    pair: (Uuid, Option<Uuid>),
) -> Around {
    let evidence: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
         VALUES ($1, 'observation', sha256(convert_to(gen_random_uuid()::text, 'UTF8'))) \
         RETURNING id",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("seed the evidence");
    let (x, r) = experiment(pool, agent, claim).await;
    let a = analysis(pool, agent, &[claim]).await;
    let mut links = Vec::new();
    for near in [
        (claim, "claim"),
        (x, "experiment"),
        (r, "experiment_result"),
        (a, "analysis"),
    ] {
        let mut ends = vec![(far, "claim")];
        if near.1 != "claim" {
            ends.push((evidence, "evidence"));
        }
        for other in ends {
            let kinds = (near.1, other.1);
            links.push((
                format!("{} to {}", kinds.0, kinds.1),
                undeclared_link(pool, near, other, pair).await,
            ));
            links.push((
                format!("{} to {}", kinds.1, kinds.0),
                undeclared_link(pool, other, near, pair).await,
            ));
        }
    }
    Around { links }
}

/// Every link needs `want`, and nobody reads one who did not before.
async fn assert_needs(pool: &PgPool, around: &Around, before: &[Uuid], want: &[Uuid], case: &str) {
    let mut wrong = Vec::new();
    for (kinds, link) in &around.links {
        let now = needs(&tuple(pool, *link).await);
        if now != all_of(want)
            || !before
                .iter()
                .all(|g| now.contains(g) || now.contains(&NOBODY))
        {
            wrong.push(format!("{kinds}: {now:?}"));
        }
    }
    assert!(wrong.is_empty(), "{case}, want {want:?}: {wrong:#?}");
}

/// Re-tenant a claim as an operator's repair does.
async fn retenant(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(pool)
        .await
        .expect("move the claim");
}

/// A claim leaves the public, or one group for another. A private link with no
/// declaration that belongs to a third group stays that group's, and is asked
/// for the claim's group too. A link that stood on the meet of its ends follows
/// the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_third_groups_private_link_is_not_handed_over_with_the_claim(pool: PgPool) {
    let (author, team) = fixture::seed_agent_with_group(&pool, "546-author").await;
    let (_, home) = fixture::seed_agent_with_group(&pool, "546-home").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "546-third").await;
    let far = public_claim_of(&pool, author, home, "546 far").await;

    let open = public_claim_of(&pool, author, team, "546 open").await;
    let links = around(&pool, author, open, far, (third, None)).await;
    set_visibility(&pool, open, "group").await;
    assert_needs(&pool, &links, &[third], &[third, team], "public to group").await;

    // The third group's link asks for the first team too by now, and three groups
    // do not fit: nobody reads it.
    retenant(&pool, open, home).await;
    assert_needs(
        &pool,
        &links,
        &[third, team],
        &[third, NOBODY],
        "a second move",
    )
    .await;

    let shared = fixture::seed_group_claim(&pool, author, team, "546 shared").await;
    let links = around(&pool, author, shared, far, (third, None)).await;
    let own = around(&pool, author, shared, far, (team, None)).await;
    retenant(&pool, shared, home).await;
    assert_needs(&pool, &links, &[third], &[third, home], "group to group").await;
    assert_needs(&pool, &own, &[], &[home], "on the meet").await;
}

/// A third group's link with two owners, or one whose far end is private to yet
/// another group, asks for three groups after the move. Two columns cannot say
/// that: nobody reads it, and it opens to its own groups again once its ends
/// leave room.
#[sqlx::test(migrations = "../../migrations")]
async fn three_groups_that_do_not_fit_end_narrower(pool: PgPool) {
    let (author, team) = fixture::seed_agent_with_group(&pool, "546-author").await;
    let (_, home) = fixture::seed_agent_with_group(&pool, "546-home").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "546-third").await;
    let (_, fourth) = fixture::seed_agent_with_group(&pool, "546-fourth").await;
    let far = public_claim_of(&pool, author, home, "546 far").await;

    let open = public_claim_of(&pool, author, team, "546 open").await;
    let links = around(&pool, author, open, far, (third, Some(fourth))).await;
    set_visibility(&pool, open, "group").await;
    assert_needs(&pool, &links, &[third], &[third, NOBODY], "two owners").await;
    set_visibility(&pool, open, "public").await;
    assert_needs(&pool, &links, &[third], &[third, fourth], "public again").await;

    let hidden = fixture::seed_group_claim(&pool, author, fourth, "546 hidden").await;
    let open = public_claim_of(&pool, author, team, "546 open too").await;
    let link = undeclared_link(&pool, (open, "claim"), (hidden, "claim"), (third, None)).await;
    set_visibility(&pool, open, "group").await;
    assert_eq!(
        needs(&tuple(&pool, link).await),
        all_of(&[third, NOBODY]),
        "a private far end"
    );
}

/// The same when the claim's own person takes it back, out of the public and
/// out of a team.
#[sqlx::test(migrations = "../../migrations")]
async fn a_take_back_hands_over_no_third_groups_link(pool: PgPool) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (person, home) = fixture::seed_human_operator(&pool, "546-person").await;
    let team = fixture::verb_team_group(&pool, "546 team", person).await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "546-third").await;
    let (_, fourth) = fixture::seed_agent_with_group(&pool, "546-fourth").await;
    let far = public_claim_of(&pool, person, third, "546 far").await;
    let act = |sql: &'static str, claim: Uuid, want: &'static str| {
        let pool = &pool;
        async move {
            let viewer = Viewer::resolve(pool, person).await.expect("viewer");
            let out: String = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
                stamp(&mut conn, Some(&viewer), person).await;
                let out = sqlx::query_scalar(sql)
                    .bind(vec![claim])
                    .bind(team)
                    .fetch_one(&mut *conn)
                    .await
                    .expect("the act");
                stamp(&mut conn, None, person).await;
                (conn, out)
            })
            .await;
            assert_eq!(out, want, "PREMISE");
        }
    };

    let draft = fixture::seed_group_claim(&pool, person, team, "546 published").await;
    publish(&pool, person, draft).await;
    let one = around(&pool, person, draft, far, (third, None)).await;
    let two = around(&pool, person, draft, far, (third, Some(fourth))).await;
    let own = around(&pool, person, draft, far, (team, None)).await;
    act(
        "SELECT outcome FROM public.epigraph_narrow_claims($1, 'group', 'x') \
          WHERE $2::uuid IS NOT NULL",
        draft,
        "narrowed",
    )
    .await;
    assert_needs(&pool, &one, &[third], &[third, team], "out of the public").await;
    assert_needs(&pool, &two, &[third], &[third, NOBODY], "two owners").await;
    assert_needs(&pool, &own, &[team], &[team], "the team's own").await;

    let shared = fixture::seed_group_claim(&pool, person, home, "546 shared").await;
    act(
        "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'x')",
        shared,
        "shared",
    )
    .await;
    let one = around(&pool, person, shared, far, (third, None)).await;
    let two = around(&pool, person, shared, far, (third, Some(fourth))).await;
    let own = around(&pool, person, shared, far, (team, None)).await;
    act(
        "SELECT outcome FROM public.epigraph_narrow_claims($1, 'private', 'x') \
          WHERE $2::uuid IS NOT NULL",
        shared,
        "narrowed",
    )
    .await;
    assert_needs(&pool, &one, &[third], &[third, home], "out of the team").await;
    assert_needs(&pool, &two, &[third], &[third, NOBODY], "two owners").await;
    assert_needs(&pool, &own, &[], &[home], "on the meet").await;
}

/// An analysis of several claims stands on none of their groups alone. Its link
/// that stood on the meet follows it from one state to the next, and a third
/// group's does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_of_an_analysis_of_several_claims_is_asked_where_it_stood(pool: PgPool) {
    let (author, team) = fixture::seed_agent_with_group(&pool, "546-author").await;
    let (_, home) = fixture::seed_agent_with_group(&pool, "546-home").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "546-third").await;
    let far = public_claim_of(&pool, author, home, "546 far").await;
    let one = public_claim_of(&pool, author, home, "546 one").await;
    let two = public_claim_of(&pool, author, home, "546 two").await;
    let a = analysis(&pool, author, &[one, two]).await;
    let meet = seeded_edge(&pool, (a, "analysis"), (far, "claim"), "supports").await;
    let theirs = undeclared_link(&pool, (a, "analysis"), (far, "claim"), (third, None)).await;

    // To the first claim's group, then (two groups) to the author's own, then,
    // with both claims in one group, to that one: there is room again.
    for (claim, group, own, asked) in [
        (one, home, home, vec![third, home]),
        (two, third, team, vec![third, NOBODY]),
        (one, third, third, vec![third, home]),
    ] {
        retenant(&pool, claim, group).await;
        assert_eq!(tuple(&pool, meet).await, private_to(own), "on the meet");
        assert_eq!(needs(&tuple(&pool, theirs).await), all_of(&asked));
    }
}

// ===========================================================================
// 4. The migration and its undo
// ===========================================================================

fn up_to(max: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await.expect("acquire");
    let done = up_to(max).run(&mut *conn).await;
    if done.is_ok() {
        sqlx::query("RESET ALL")
            .execute(&mut *conn)
            .await
            .expect("RESET ALL");
    } else {
        drop(conn.detach());
    }
    done
}

/// Body, attributes, owner and ACL of 546's functions, and its trigger.
async fn catalog(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT concat_ws('|', p.proname, md5(p.prosrc), p.prosecdef, p.provolatile, \
                          p.proconfig, p.proowner::regrole, p.proacl) \
           FROM pg_proc p WHERE p.proname IN ('epigraph_propagate_tenancy', \
                                              'epigraph_edges_source_link_hold') \
         UNION ALL \
         SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t \
          WHERE t.tgname = 'edges_tenancy_source_link_hold' \
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("read the catalog")
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/546-undo.sql"),
    )
    .expect("the 546 undo runbook")
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    Some(e.as_database_error()?.code()?.into_owned())
}

const FOREIGN: &str = "CREATE OR REPLACE FUNCTION public.epigraph_propagate_tenancy() \
     RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
     AS $$ BEGIN RETURN NULL; END $$";

#[sqlx::test(migrations = false)]
async fn the_546_undo_restores_the_catalog_below_546(pool: PgPool) {
    migrate(&pool, 545).await.expect("below 546");
    let before = catalog(&pool).await;
    assert_eq!(before.len(), 1, "PREMISE: 491's body alone: {before:?}");
    migrate(&pool, 546).await.expect("546");
    let at = catalog(&pool).await;
    assert_eq!(at.len(), 3, "{at:?}");
    for run in 1..=2 {
        sqlx::raw_sql(&undo_sql())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo, run {run}: {e}"));
        assert_eq!(catalog(&pool).await, before, "run {run}");
    }
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 546")
        .execute(&pool)
        .await
        .expect("forget 546");
    migrate(&pool, 546).await.expect("546 again");
    assert_eq!(catalog(&pool).await, at);
}

/// The table is the only record of what a plan's kept links were, so the undo
/// refuses while it has a row, names the plans to revert, and changes nothing.
/// The operator can decide to drop the rows.
#[sqlx::test(migrations = "../../migrations")]
async fn the_546_undo_refuses_while_a_link_is_recorded(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "undo-guard").await;
    let mut claims = Vec::new();
    for i in 0..5 {
        claims.push(fixture::seed_public_claim(&pool, author, &format!("end {i}")).await);
    }
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) VALUES ($1, $2, 'p') \
         RETURNING id",
    )
    .bind(claims[1])
    .bind(author)
    .fetch_one(&pool)
    .await
    .expect("an experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) VALUES ($1, 'manual') \
         RETURNING id",
    )
    .bind(experiment)
    .fetch_one(&pool)
    .await
    .expect("a result");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('t', 'x', $1, ARRAY[$2]) RETURNING id",
    )
    .bind(author)
    .bind(claims[2])
    .fetch_one(&pool)
    .await
    .expect("an analysis");
    let far = claims[4];
    let mut plans = Vec::new();
    for (claim, state) in [
        (claims[0], "applied"),
        (claims[1], "applied"),
        (claims[2], "applied"),
        (claims[3], "reverted"),
        (far, "skipped"),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("triggers off");
        let plan: Uuid = sqlx::query_scalar(
            "INSERT INTO privatization_plans (state, mode, target_group_id, selector, created_by) \
             VALUES ('applied', 'restrict', $1, '{}', $2) RETURNING id",
        )
        .bind(group)
        .bind(author)
        .fetch_one(&mut *tx)
        .await
        .expect("a plan");
        sqlx::query(
            "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, \
                before_visibility, before_owner_group_id, before_had_embedding, state) \
             VALUES ($1, 'claim', $2, 0, 'public', $3, false, $4)",
        )
        .bind(plan)
        .bind(claim)
        .bind(group)
        .bind(state)
        .execute(&mut *tx)
        .await
        .expect("its item");
        tx.commit().await.expect("commit");
        plans.push(plan);
    }
    let record = |source: Uuid, ty: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "WITH e AS (INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                              relationship) \
                            VALUES ($1, $2, $3, 'claim', 'supports') RETURNING id) \
                 INSERT INTO plan_kept_links (edge_id, origin, ends, stands) \
                 SELECT e.id, ARRAY[$4, NULL]::uuid[], '{}', ARRAY[$4, NULL, NULL, NULL]::uuid[] \
                   FROM e",
            )
            .bind(source)
            .bind(ty)
            .bind(far)
            .bind(group)
            .execute(&pool)
            .await
            .expect("record a link");
        }
    };
    let undo = |setting: &'static str| {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquire").detach();
            sqlx::raw_sql(setting)
                .execute(&mut conn)
                .await
                .expect("the setting");
            sqlx::raw_sql(&undo_sql()).execute(&mut conn).await.err()
        }
    };
    let rows = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM plan_kept_links")
            .fetch_one(&pool)
            .await
            .expect("count the records")
    };
    let at = catalog(&pool).await;

    // A link only a plan that is already undone, or that skipped its claim, touched.
    record(claims[3], "claim").await;
    let e = undo("SELECT 1").await.expect("one row refuses");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    let text = e.to_string();
    assert!(text.contains("has 1 row(s)"), "{text}");
    assert!(text.contains("No applied plan holds one"), "{text}");

    for (source, ty) in [
        (claims[0], "claim"),
        (experiment, "experiment"),
        (result, "experiment_result"),
        (analysis, "analysis"),
    ] {
        record(source, ty).await;
    }
    for setting in ["SELECT 1", "SET epigraph.undo_546_drop_kept_links = 'yes'"] {
        let e = undo(setting).await.expect("the rows refuse");
        assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{setting}: {e}");
        let text = e.to_string();
        assert!(text.contains("has 5 row(s)"), "{text}");
        for (i, plan) in plans.iter().enumerate() {
            assert_eq!(text.contains(&plan.to_string()), i < 3, "plan {i}: {text}");
        }
    }
    assert_eq!(catalog(&pool).await, at, "nothing changed");
    assert_eq!(rows().await, 5, "nothing changed");

    if let Some(e) = undo("SET epigraph.undo_546_drop_kept_links = 'on'").await {
        panic!("the operator's decision: {e}");
    }
    assert_eq!(catalog(&pool).await.len(), 1, "491's body alone");
    let table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.plan_kept_links')::text")
            .fetch_one(&pool)
            .await
            .expect("look for the table");
    assert_eq!(table, None);
}

/// A job that is still writing a record when the undo starts is waited for, not
/// overlooked: the undo stops on its lock and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_546_undo_waits_for_a_record_that_is_being_written(pool: PgPool) {
    let at = catalog(&pool).await;
    let mut job = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO plan_kept_links (edge_id, origin, ends, stands) \
         VALUES ($1, ARRAY[$1, NULL]::uuid[], '{}', ARRAY[$1, NULL, NULL, NULL]::uuid[])",
    )
    .bind(Uuid::new_v4())
    .execute(&mut *job)
    .await
    .expect("record a link");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&mut conn)
        .await
        .expect_err("the job stands");
    assert_eq!(sqlstate(&e).as_deref(), Some("55P03"), "{e}");
    job.commit().await.expect("commit");
    assert_eq!(catalog(&pool).await, at, "nothing changed");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&mut conn)
        .await
        .expect_err("the record refuses");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
}

/// A record that is committed while the undo waits for its job is counted: the undo
/// refuses, and the record and its table stand.
#[sqlx::test(migrations = "../../migrations")]
async fn the_546_undo_counts_a_record_committed_while_it_waits(pool: PgPool) {
    async fn pid(conn: &mut PgConnection) -> i32 {
        sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(conn)
            .await
            .expect("the session's pid")
    }
    let at = catalog(&pool).await;
    let link = Uuid::new_v4();
    let mut job = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO plan_kept_links (edge_id, origin, ends, stands) \
         VALUES ($1, ARRAY[$1, NULL]::uuid[], '{}', ARRAY[$1, NULL, NULL, NULL]::uuid[])",
    )
    .bind(link)
    .execute(&mut *job)
    .await
    .expect("record a link");
    let writer = pid(&mut job).await;
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let waiter = pid(&mut conn).await;
    let sql = undo_sql();
    let undo = sqlx::raw_sql(&sql).execute(&mut conn);
    let commit = async {
        // Less than the 3 s after which the undo gives up.
        let mut blocked = false;
        for _ in 0..400 {
            blocked = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(writer)
                .bind(waiter)
                .fetch_one(&pool)
                .await
                .expect("who blocks the undo");
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        job.commit().await.expect("commit");
        blocked
    };
    let (ended, blocked) = tokio::join!(undo, commit);
    assert!(blocked, "PREMISE: the undo waits for the job");
    let e = ended.expect_err("the record refuses");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(catalog(&pool).await, at, "nothing changed");
    let left: Vec<Uuid> = sqlx::query_scalar("SELECT edge_id FROM plan_kept_links")
        .fetch_all(&pool)
        .await
        .expect("the table stands");
    assert_eq!(left, [link]);
}

#[sqlx::test(migrations = false)]
async fn migration_546_and_its_undo_refuse_a_foreign_body(pool: PgPool) {
    migrate(&pool, 545).await.expect("below 546");
    sqlx::raw_sql(FOREIGN)
        .execute(&pool)
        .await
        .expect("foreign");
    let at = catalog(&pool).await;
    let e = migrate(&pool, 546).await.expect_err("546 refuses");
    let code = match &e {
        sqlx::migrate::MigrateError::Execute(e)
        | sqlx::migrate::MigrateError::ExecuteMigration(e, _) => sqlstate(e),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("55000"), "{e}");

    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses");
    drop(conn.detach());
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(catalog(&pool).await, at, "nothing changed");
}

/// 546's trigger asks by 482's rule, so 482's undo refuses while it stands.
#[sqlx::test(migrations = "../../migrations")]
async fn the_482_undo_waits_for_the_546_undo(pool: PgPool) {
    let undo_482 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/482-undo.sql"),
    )
    .expect("the 482 undo runbook");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo_482)
        .execute(&mut conn)
        .await
        .expect_err("546 stands");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e:?}");
    assert!(e.to_string().contains("Run 546-undo.sql first"), "{e}");
}

/// 546's propagation reads the columns 472's undo drops, so that undo refuses
/// while 546 stands, and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_472_undo_waits_for_the_546_undo(pool: PgPool) {
    let undo_472 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/472-undo.sql"),
    )
    .expect("the 472 undo runbook");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo_472)
        .execute(&mut conn)
        .await
        .expect_err("546 stands");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e:?}");
    assert!(e.to_string().contains("Run 546-undo.sql first"), "{e}");
}
