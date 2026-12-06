//! Migration 406 (backlog 34864fb5, items 6 and 7 for papers).
//!
//! * THE NARROWING GUARD: a privileged re-tenant narrows a paper (public to a
//!   group, or one group's row to another's) only while no edge incident to
//!   it reaches a claim, evidence row, workflow or paper outside the new
//!   owner group, and no incident edge is owned or co-owned by another group.
//!
//! All names and keys are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

/// A paper row written as the harness (superuser) with its declared tenancy.
async fn paper(pool: &PgPool, doi: &str, vis: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, $1, $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(vis)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

/// A plain edge, its tenancy stamped by the insert trigger (the meet).
async fn edge(pool: &PgPool, src: (Uuid, &str), tgt: (Uuid, &str), relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

async fn tenancy(pool: &PgPool, paper: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM papers WHERE id = $1")
        .bind(paper)
        .fetch_one(pool)
        .await
        .expect("paper tenancy")
}

/// A privileged (harness) re-tenant of `paper` to `(vis, owner)`: `Err` with
/// the database's message when refused.
async fn re_tenant(pool: &PgPool, paper: Uuid, vis: &str, owner: Uuid) -> Result<(), String> {
    sqlx::query("UPDATE papers SET visibility = $2, owner_group_id = $3 WHERE id = $1")
        .bind(paper)
        .bind(vis)
        .bind(owner)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

// ===========================================================================
// 1. The narrowing guard (item 7)
// ===========================================================================

/// A public paper another group's claim cites is not privatized by a
/// maintenance re-tenant; a paper only its new owner's claims cite (and the
/// public author agents) is. Before 406 the first re-tenant went through and
/// B's claim lost the document it cites.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_tenant_cannot_privatize_a_paper_another_groups_claim_cites(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "narrow-a").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "narrow-b").await;
    let cited = paper(&pool, "10.5555/narrow-cited", "public", ga).await;
    let b_claim = fixture::seed_group_claim(&pool, b, gb, "B's claim citing the paper").await;
    edge(&pool, (cited, "paper"), (b_claim, "claim"), "asserts").await;

    let err = re_tenant(&pool, cited, "group", ga)
        .await
        .expect_err("a paper B's claim cites must not become A's private row");
    assert!(
        err.contains("PTN01"),
        "refused by the narrowing guard: {err}"
    );
    assert_eq!(
        tenancy(&pool, cited).await,
        ("public".to_string(), ga),
        "the refused re-tenant changed nothing"
    );

    // A world-owned public claim is everyone's: it counts too.
    let world_cited = paper(&pool, "10.5555/narrow-world", "public", ga).await;
    let public_claim = fixture::seed_public_claim(&pool, b, "a public claim").await;
    edge(
        &pool,
        (world_cited, "paper"),
        (public_claim, "claim"),
        "asserts",
    )
    .await;
    let err = re_tenant(&pool, world_cited, "group", ga)
        .await
        .expect_err("a paper a public claim cites must not be privatized");
    assert!(err.contains("PTN01"), "{err}");

    // Control: cited only by A's own claim, authored by a (public) agent.
    let own = paper(&pool, "10.5555/narrow-own", "public", ga).await;
    let a_claim = fixture::seed_group_claim(&pool, a, ga, "A's own claim").await;
    edge(&pool, (own, "paper"), (a_claim, "claim"), "asserts").await;
    edge(&pool, (a, "agent"), (own, "paper"), "authored").await;
    re_tenant(&pool, own, "group", ga)
        .await
        .expect("a paper only its new owner's claims cite may be narrowed");
    assert_eq!(tenancy(&pool, own).await, ("group".to_string(), ga));
}

/// An edge on the paper that is itself another group's (here a declared
/// `('group', B)` authorship edge) blocks the narrowing, and so does moving a
/// group's row to another group while the first group's claim cites it.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_edge_or_a_regroup_away_from_a_citing_group_is_refused(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "regroup-a").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "regroup-b").await;
    let (_c, gc) = fixture::seed_agent_with_group(&pool, "regroup-c").await;

    let held = paper(&pool, "10.5555/narrow-edge", "public", ga).await;
    let e = edge(&pool, (b, "agent"), (held, "paper"), "authored").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .bind(gb)
    .execute(&pool)
    .await
    .expect("make the authorship edge B's");
    let err = re_tenant(&pool, held, "group", ga)
        .await
        .expect_err("B's edge on the paper blocks the narrowing");
    assert!(err.contains("PTN01"), "{err}");

    let a_row = paper(&pool, "10.5555/narrow-regroup", "group", ga).await;
    let a_claim = fixture::seed_group_claim(&pool, a, ga, "A's claim").await;
    edge(&pool, (a_row, "paper"), (a_claim, "claim"), "asserts").await;
    let err = re_tenant(&pool, a_row, "group", gc)
        .await
        .expect_err("A's row A's claim cites must not move to C");
    assert!(err.contains("PTN01"), "{err}");
    assert_eq!(tenancy(&pool, a_row).await, ("group".to_string(), ga));

    // Widening is not narrowing: the same row may go public.
    re_tenant(&pool, a_row, "public", ga)
        .await
        .expect("a widening is not checked by the narrowing guard");
}

// ===========================================================================
// 2. The widening (item 6): a group's paper follows its claims
// ===========================================================================

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn set_gucs(conn: &mut sqlx::PgConnection, groups: &str, writable: &str, principal: &str) {
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(principal)
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would.
async fn stamp(conn: &mut sqlx::PgConnection, pool: &PgPool, agent: Uuid) {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    set_gucs(conn, &groups, &writable, &agent.to_string()).await;
}

type Outcomes = Vec<(Uuid, String)>;

/// `agent` publicizes `claims` on the application role, stamped as itself.
async fn publicize(pool: &PgPool, agent: Uuid, claims: &[Uuid]) -> Outcomes {
    let p = pool.clone();
    let claims = claims.to_vec();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        let out: Outcomes = sqlx::query_as(
            "SELECT claim_id, outcome FROM public.epigraph_publicize_claims($1, 'open it up')",
        )
        .bind(&claims)
        .fetch_all(&mut *conn)
        .await
        .expect("publicize on the app role");
        (conn, out)
    })
    .await
}

/// `agent` shares `claims` with `team` on the application role.
async fn share(pool: &PgPool, agent: Uuid, claims: &[Uuid], team: Uuid) -> Outcomes {
    let p = pool.clone();
    let claims = claims.to_vec();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        let out: Outcomes = sqlx::query_as(
            "SELECT claim_id, outcome \
               FROM public.epigraph_share_claims_with_team($1, $2, 'share the draft')",
        )
        .bind(&claims)
        .bind(team)
        .fetch_all(&mut *conn)
        .await
        .expect("share on the app role");
        (conn, out)
    })
    .await
}

/// A keyed TEAM group with `agent` as a writer.
async fn team_with_writer(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    add_member(pool, id, agent, "writer").await;
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// How many of `ids` in `table` an application session whose READ set is
/// `groups` reads.
async fn reads(pool: &PgPool, groups: &[Uuid], table: &str, ids: &[Uuid]) -> i64 {
    let groups = csv(groups);
    let ids = ids.to_vec();
    let sql = format!("SELECT count(*) FROM {table} WHERE id = ANY($1)");
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, &groups, "", "").await;
        let n: i64 = sqlx::query_scalar(&sql)
            .bind(&ids)
            .fetch_one(&mut *conn)
            .await
            .expect("read on the app role");
        (conn, n)
    })
    .await
}

async fn edge_tuple(pool: &PgPool, edge: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge tuple")
}

/// The `details` of every security event of `event_type`, oldest first.
async fn events(pool: &PgPool, event_type: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = $1 ORDER BY created_at, id",
    )
    .bind(event_type)
    .fetch_all(pool)
    .await
    .expect("security events")
}

/// A group paper widens with its claims, and only once nothing it asserts
/// is still private: publicizing one of its two claims leaves the paper (its
/// title) private; publicizing the second makes the paper and its edges
/// public, so an outsider reads the document the public claims cite. Before
/// 406 the paper stayed private after both, and its `asserts` edges onto the
/// public claims stayed the group's.
#[sqlx::test(migrations = "../../migrations")]
async fn publicizing_every_claim_of_a_group_paper_widens_the_paper(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "widen-a").await;
    let s = paper(&pool, "10.5555/widen-solo", "group", ga).await;
    let c1 = fixture::seed_group_claim(&pool, a, ga, "the first claim").await;
    let c2 = fixture::seed_group_claim(&pool, a, ga, "the second claim").await;
    let e1 = edge(&pool, (s, "paper"), (c1, "claim"), "asserts").await;
    let e2 = edge(&pool, (s, "paper"), (c2, "claim"), "asserts").await;
    let au = edge(&pool, (a, "agent"), (s, "paper"), "authored").await;
    assert_eq!(edge_tuple(&pool, e1).await, ("group".to_string(), ga));
    assert_eq!(reads(&pool, &[], "papers", &[s]).await, 0, "CALIBRATION");

    assert_eq!(
        publicize(&pool, a, &[c1]).await,
        vec![(c1, "publicized".to_string())]
    );
    assert_eq!(
        tenancy(&pool, s).await,
        ("group".to_string(), ga),
        "a paper with a claim still private stays private"
    );
    assert_eq!(reads(&pool, &[], "papers", &[s]).await, 0);
    let kept = events(&pool, "paper.widened").await;
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0]["papers_kept"][0]["paper_id"], s.to_string());
    assert_eq!(kept[0]["papers_kept"][0]["why"], "narrower_reference");

    assert_eq!(
        publicize(&pool, a, &[c2]).await,
        vec![(c2, "publicized".to_string())]
    );
    assert_eq!(
        tenancy(&pool, s).await,
        ("public".to_string(), ga),
        "every claim public: the paper is public, its owner kept"
    );
    for e in [e1, e2, au] {
        assert_eq!(edge_tuple(&pool, e).await.0, "public", "edge {e} re-met");
    }
    assert_eq!(reads(&pool, &[], "papers", &[s]).await, 1);
    assert_eq!(reads(&pool, &[], "edges", &[e1, e2, au]).await, 3);
    let widened = events(&pool, "paper.widened").await;
    assert_eq!(widened.len(), 2);
    assert_eq!(widened[1]["papers_widened"][0], s.to_string());
    assert_eq!(widened[1]["act"], "publicize");
}

/// A share moves a personal group's paper to the team with the last of its
/// claims, and its edges with it: a team member who is not the sharer reads
/// it. Before 406 it stayed in the sharer's personal group.
#[sqlx::test(migrations = "../../migrations")]
async fn sharing_every_claim_of_a_paper_moves_the_paper_to_the_team(pool: PgPool) {
    let (a, home) = fixture::seed_agent_with_group(&pool, "share-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "share-b").await;
    let team = team_with_writer(&pool, a).await;
    add_member(&pool, team, b, "reader").await;
    let s = paper(&pool, "10.5555/share-solo", "group", home).await;
    let c1 = fixture::seed_group_claim(&pool, a, home, "a draft claim").await;
    let c2 = fixture::seed_group_claim(&pool, a, home, "another draft claim").await;
    let e1 = edge(&pool, (s, "paper"), (c1, "claim"), "asserts").await;
    edge(&pool, (s, "paper"), (c2, "claim"), "asserts").await;
    let au = edge(&pool, (a, "agent"), (s, "paper"), "authored").await;

    let out = share(&pool, a, &[c1, c2], team).await;
    assert!(out.iter().all(|(_, o)| o == "shared"), "{out:?}");
    assert_eq!(tenancy(&pool, s).await, ("group".to_string(), team));
    assert_eq!(edge_tuple(&pool, e1).await, ("group".to_string(), team));
    assert_eq!(edge_tuple(&pool, au).await, ("group".to_string(), team));
    assert_eq!(reads(&pool, &[team], "papers", &[s]).await, 1);
    assert_eq!(reads(&pool, &[team], "edges", &[e1, au]).await, 2);
    assert_eq!(
        reads(&pool, &[], "papers", &[s]).await,
        0,
        "still not public"
    );
}

/// An act whose claims no group paper names answers exactly as before and
/// writes no paper event.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_without_a_paper_is_unchanged(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "plain-a").await;
    let c = fixture::seed_group_claim(&pool, a, ga, "a claim from no document").await;
    assert_eq!(
        publicize(&pool, a, &[c]).await,
        vec![(c, "publicized".to_string())]
    );
    assert!(events(&pool, "paper.widened").await.is_empty());
}

/// 370's text, with 406's one statement.
const FRAGMENT_PUBLICIZE: &str = "    -- 406: the act's group papers follow their claims (section 4).\n    PERFORM public.epigraph_widen_act_papers(v_todo, v_owners, NULL, 'publicize', p_reason);\n\n";
const FRAGMENT_SHARE: &str = "    -- 406: the act's group papers follow their claims (section 4).\n    PERFORM public.epigraph_widen_act_papers(v_cls_ids, ARRAY[v_home], p_group_id, 'share',\n                                             p_reason);\n\n";

/// Each re-stated act is 370's body plus exactly one statement: stripped of
/// it, the md5 is 370's (the value 406's precondition checks).
#[sqlx::test(migrations = "../../migrations")]
async fn the_restated_acts_are_370s_bodies_plus_one_statement(pool: PgPool) {
    for (signature, fragment, md5_370) in [
        (
            "public.epigraph_publicize_claims(uuid[], text)",
            FRAGMENT_PUBLICIZE,
            "deba7e2e4683b737c5a6f21ce3a4bb72",
        ),
        (
            "public.epigraph_share_claims_with_team(uuid[], uuid, text)",
            FRAGMENT_SHARE,
            "70f96cfc841096456e53dc6b42939d7f",
        ),
    ] {
        let (count, stripped): (i32, String) = sqlx::query_as(
            "SELECT (length(p.prosrc) - length(replace(p.prosrc, $2, ''))) / length($2), \
                    md5(replace(p.prosrc, $2, '')) \
               FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
        )
        .bind(signature)
        .bind(fragment)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("{signature}: {e}"));
        assert_eq!(count, 1, "{signature}: 406's statement appears once");
        assert_eq!(stripped, md5_370, "{signature}: otherwise 370's body");
    }
}
