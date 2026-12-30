//! Migration 406 (backlog 34864fb5, items 6 and 7 for papers).
//!
//! * THE NARROWING GUARD: a privileged re-tenant narrows a paper (public to a
//!   group, or one group's row to another's) only while no edge incident to
//!   it reaches a tenanted row (claim, evidence, workflow, paper, frame,
//!   context, perspective, community) that is public or outside the new
//!   owner group, and no incident edge is owned or co-owned by another group.
//!   An admitted narrowing re-meets the paper's edges, so none stays public.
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
    let asserts = edge(&pool, (own, "paper"), (a_claim, "claim"), "asserts").await;
    let authored = edge(&pool, (a, "agent"), (own, "paper"), "authored").await;
    assert_eq!(
        edge_tuple(&pool, authored).await.0,
        "public",
        "CALIBRATION: the authorship of a public paper is public"
    );
    re_tenant(&pool, own, "group", ga)
        .await
        .expect("a paper only its new owner's claims cite may be narrowed");
    assert_eq!(tenancy(&pool, own).await, ("group".to_string(), ga));
    // The admitted narrowing re-met the paper's edges: no public edge names
    // the now-private paper.
    assert_eq!(
        edge_tuple(&pool, authored).await,
        ("group".to_string(), ga),
        "the authorship edge follows the paper into A's group"
    );
    assert_eq!(edge_tuple(&pool, asserts).await, ("group".to_string(), ga));
}

/// A `visibility = 'public'` claim owned by `group` (what an in-place
/// publicize leaves: the claim keeps its owner).
async fn public_claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES (gen_random_uuid(), $1, sha256(convert_to($1, 'UTF8')), 0.8, $2, true, \
                 'public', $3) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("public claim")
}

/// A paper publicized in place (public, owner A) whose claims A publicized
/// (public, owner A) is not narrowed back into A's group: the public readers
/// of A's public claim would lose the document it names, and the public
/// `asserts` edge would name a private paper. Before the fix the guard
/// counted only rows owned outside the new owner, so this was admitted and
/// the edge stayed public onto a group paper.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_its_own_groups_public_claim_cites_is_not_privatized(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "narrow-own-public").await;
    let p = paper(&pool, "10.5555/narrow-own-public", "public", ga).await;
    let c = public_claim_of(&pool, a, ga, "A's public claim").await;
    let e = edge(&pool, (p, "paper"), (c, "claim"), "asserts").await;
    assert_eq!(
        edge_tuple(&pool, e).await.0,
        "public",
        "CALIBRATION: the edge between two public rows is public"
    );
    let err = re_tenant(&pool, p, "group", ga)
        .await
        .expect_err("a paper a public claim cites must not become private");
    assert!(err.contains("PTN01"), "{err}");
    assert_eq!(tenancy(&pool, p).await, ("public".to_string(), ga));
    assert_eq!(edge_tuple(&pool, e).await.0, "public");
}

/// A frame is tenanted (258), so another group's public frame linked to the
/// paper by a world-owned edge blocks the narrowing too. Before the fix the
/// guard's join read claims, evidence, workflows and papers only.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_frame_on_the_paper_blocks_the_narrowing(pool: PgPool) {
    let (_a, ga) = fixture::seed_agent_with_group(&pool, "narrow-frame-a").await;
    let (_b, gb) = fixture::seed_agent_with_group(&pool, "narrow-frame-b").await;
    let p = paper(&pool, "10.5555/narrow-frame", "public", ga).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('narrow-frame-b', ARRAY['h0','h1']::text[], 'public', $1) RETURNING id",
    )
    .bind(gb)
    .fetch_one(&pool)
    .await
    .expect("B's public frame");
    edge(&pool, (frame, "frame"), (p, "paper"), "about").await;
    let err = re_tenant(&pool, p, "group", ga)
        .await
        .expect_err("B's frame on the paper blocks the narrowing");
    assert!(err.contains("PTN01"), "{err}");
    assert_eq!(tenancy(&pool, p).await, ("public".to_string(), ga));
}

/// The widening acts' declaration to the guard names ONE transaction and ONE
/// paper: a constant `on`, or a value naming another transaction, does not
/// switch the guard off for a privileged session; only `<this xact>:<paper>`
/// does. Before the fix any privileged session could set `on` and narrow a
/// paper another group's claim cites.
#[sqlx::test(migrations = "../../migrations")]
async fn the_guards_act_declaration_names_one_transaction_and_one_paper(pool: PgPool) {
    let (_a, ga) = fixture::seed_agent_with_group(&pool, "narrow-guc-a").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "narrow-guc-b").await;
    let p = paper(&pool, "10.5555/narrow-guc", "public", ga).await;
    let b_claim = fixture::seed_group_claim(&pool, b, gb, "B's claim citing it").await;
    edge(&pool, (p, "paper"), (b_claim, "claim"), "asserts").await;

    for value in ["on".to_string(), format!("1:{p}")] {
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query("SELECT set_config('epigraph.paper_widening_act', $1, true)")
            .bind(&value)
            .execute(&mut *tx)
            .await
            .expect("set the declaration");
        let err = sqlx::query(
            "UPDATE papers SET visibility = 'group', owner_group_id = $2 WHERE id = $1",
        )
        .bind(p)
        .bind(ga)
        .execute(&mut *tx)
        .await
        .expect_err("a declaration naming no act of this transaction is ignored");
        assert!(format!("{err:?}").contains("PTN01"), "{value}: {err:?}");
        tx.rollback().await.expect("rollback");
    }

    // Control: the exact declaration an act makes is honoured (so the two
    // refusals above are the matching rule's, not a guard that ignores it).
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(
        "SELECT set_config('epigraph.paper_widening_act', \
                           pg_current_xact_id()::text || ':' || $1::text, true)",
    )
    .bind(p)
    .execute(&mut *tx)
    .await
    .expect("declare");
    sqlx::query("UPDATE papers SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(p)
        .bind(ga)
        .execute(&mut *tx)
        .await
        .expect("the act's own declaration passes the guard");
    tx.rollback().await.expect("rollback");
    assert_eq!(tenancy(&pool, p).await, ("public".to_string(), ga));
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
    let (a, ga) = fixture::seed_human_operator(&pool, "widen-a").await;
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
    let (a, home) = fixture::seed_human_operator(&pool, "share-a").await;
    let (b, _) = fixture::seed_human_operator(&pool, "share-b").await;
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
    let (a, ga) = fixture::seed_human_operator(&pool, "plain-a").await;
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
/// it, the md5 is 370's (the value 406's precondition checks). On a database
/// migrated through 412: 413 re-states publicize again (the source-owned edge
/// rule, over this body), and its own test pins that body.
#[sqlx::test(migrations = false)]
async fn the_restated_acts_are_370s_bodies_plus_one_statement(pool: PgPool) {
    migrate(&pool, &up_to(412)).await;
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

// ===========================================================================
// 3. The merge into the target scope's row, the redirect and the revert
// ===========================================================================

/// `by`'s ingest's `paper -asserts-> claim` edge, written as the walk writes
/// it (ingest-written, marked by `by`).
async fn ingest_asserts(pool: &PgPool, paper: Uuid, claim: Uuid, by: Uuid) -> Uuid {
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        by,
        paper,
        "paper",
        claim,
        "claim",
        "asserts",
        None,
    )
    .await
    .expect("asserts")
    .0
    .id
}

/// `by`'s ingest record of `claim` through `paper` (`paper -ingested_claim->
/// claim`), written by the walk's own writer.
async fn ingest_record(pool: &PgPool, paper: Uuid, claim: Uuid, by: Uuid, created: bool) {
    let mut conn = pool.acquire().await.expect("conn");
    assert!(epigraph_db::ClaimIngestRepository::record_signed_conn(
        &mut conn,
        None,
        paper,
        claim,
        by,
        created,
        &[],
        "ingest_document",
        "test-pipeline",
    )
    .await
    .expect("record"));
}

/// The 366 record of `by`'s ingest of `paper`.
async fn paper_record(pool: &PgPool, paper: Uuid, by: Uuid) {
    sqlx::query(
        "INSERT INTO paper_ingest_records (paper_id, ingested_by, tool) \
         VALUES ($1, $2, 'ingest_document')",
    )
    .bind(paper)
    .bind(by)
    .execute(pool)
    .await
    .expect("paper ingest record");
}

/// The distinct documents whose ingest records of `claim` `viewer` reads
/// (`ClaimIngestRepository::for_claim`, the reader of `get_claim`'s
/// `corroborated_by` and `ingesters`).
async fn recording_papers(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
) -> Vec<Uuid> {
    let mut conn = pool.acquire().await.expect("conn");
    let got = epigraph_db::ClaimIngestRepository::for_claim(&mut conn, viewer, claim)
        .await
        .expect("for_claim");
    let mut papers: Vec<Uuid> = got.records.iter().map(|r| r.paper_id).collect();
    papers.sort();
    papers.dedup();
    papers
}

async fn doi_of(pool: &PgPool, paper: Uuid) -> String {
    sqlx::query_scalar("SELECT doi FROM papers WHERE id = $1")
        .bind(paper)
        .fetch_one(pool)
        .await
        .expect("doi")
}

/// Edges naming `paper` as either end.
async fn edges_naming(pool: &PgPool, paper: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE (source_type = 'paper' AND source_id = $1) \
            OR (target_type = 'paper' AND target_id = $1)",
    )
    .bind(paper)
    .fetch_one(pool)
    .await
    .expect("edges naming the paper")
}

/// `epigraph_paper_merged_into(paper)` on the application role, read set
/// `groups`.
async fn merged_into(pool: &PgPool, groups: &[Uuid], paper: Uuid) -> Option<Uuid> {
    let groups = csv(groups);
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, &groups, "", "").await;
        let r: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_paper_merged_into($1)")
            .bind(paper)
            .fetch_one(&mut *conn)
            .await
            .expect("redirect on the app role");
        (conn, r)
    })
    .await
}

struct Merged {
    a: Uuid,
    ga: Uuid,
    s: Uuid,
    t: Uuid,
    x: Uuid,
    p: Uuid,
}

/// A's private copy S of a document whose public row T another ingester O
/// wrote. O's ingest created the public claim P; A's private ingest created
/// the private claim X and converged onto P (so a member of A's group reads
/// two documents recording P: S and T, one document twice). A also ingested
/// the document publicly earlier (A's own assertion of P on T), so A's
/// converged assertion of P is parallel to one T already holds.
async fn seed_private_copy_of_a_public_document(pool: &PgPool) -> Merged {
    let (a, ga) = fixture::seed_human_operator(pool, "merge-a").await;
    let (o, go) = fixture::seed_agent_with_group(pool, "merge-o").await;
    let doi = "10.5555/merge-doc";
    let t = paper(pool, doi, "public", go).await;
    let s = paper(pool, doi, "group", ga).await;
    sqlx::query("UPDATE papers SET title = 'A working title' WHERE id = $1")
        .bind(s)
        .execute(pool)
        .await
        .expect("title the private copy");

    let p = fixture::seed_public_claim(pool, o, "the public finding").await;
    ingest_asserts(pool, t, p, o).await;
    ingest_record(pool, t, p, o, true).await;
    ingest_asserts(pool, t, p, a).await;
    ingest_record(pool, t, p, a, false).await;
    paper_record(pool, t, o).await;

    let x = fixture::seed_group_claim(pool, a, ga, "the private finding").await;
    ingest_asserts(pool, s, x, a).await;
    ingest_record(pool, s, x, a, true).await;
    edge(pool, (a, "agent"), (s, "paper"), "authored").await;
    paper_record(pool, s, a).await;
    Merged { a, ga, s, t, x, p }
}

/// Publicizing the last private claim of A's private copy of a document the
/// public already holds MERGES the copy into the public row: every edge that
/// named the copy names the public row (an assertion it already held, by the
/// same principal, is closed rather than doubled), A's ingest record is
/// copied, the copy is retired under a key no lookup reaches, the title
/// disagreement is recorded, and the document is counted ONCE among P's
/// recording documents. Before 406 the copy stayed private and a member of
/// A's group read P as recorded by two documents, S and T.
#[sqlx::test(migrations = "../../migrations")]
async fn publicizing_a_private_copy_merges_it_into_the_public_row(pool: PgPool) {
    let m = seed_private_copy_of_a_public_document(&pool).await;
    // A's private ingest converged onto the public claim P too.
    ingest_asserts(&pool, m.s, m.p, m.a).await;
    ingest_record(&pool, m.s, m.p, m.a, false).await;
    let member = epigraph_db::visibility::Viewer::resolve(&pool, m.a)
        .await
        .expect("member viewer");
    let mut both = vec![m.s, m.t];
    both.sort();
    assert_eq!(
        recording_papers(&pool, &member, m.p).await,
        both,
        "CALIBRATION: one document, two rows"
    );

    assert_eq!(
        publicize(&pool, m.a, &[m.x]).await,
        vec![(m.x, "publicized".to_string())]
    );

    assert_eq!(
        recording_papers(&pool, &member, m.p).await,
        vec![m.t],
        "the merged document is counted once"
    );
    let public = fixture::public_viewer(&pool).await;
    assert_eq!(recording_papers(&pool, &public, m.x).await, vec![m.t]);
    assert_eq!(edges_naming(&pool, m.s).await, 0, "every edge moved");
    assert_eq!(
        doi_of(&pool, m.s).await,
        format!("urn:epigraph:merged:{}", m.s)
    );
    assert_eq!(tenancy(&pool, m.s).await, ("group".to_string(), m.ga));
    let in_force_a_on_p: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'asserts' AND (valid_to IS NULL OR valid_to > now()) \
            AND properties -> 'ingest_written' ->> 'by' = $3::text",
    )
    .bind(m.t)
    .bind(m.p)
    .bind(m.a)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        in_force_a_on_p, 1,
        "A's parallel assertion is closed, not doubled"
    );
    let copied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM paper_ingest_records WHERE paper_id = $1 AND ingested_by = $2",
    )
    .bind(m.t)
    .bind(m.a)
    .fetch_one(&pool)
    .await
    .expect("records");
    assert_eq!(copied, 1, "A's ingest provenance is kept on the survivor");

    let (merge_id, dis): (Uuid, serde_json::Value) = sqlx::query_as(
        "SELECT id, disagreements FROM paper_merges WHERE merged_paper_id = $1 \
            AND merged_into = $2 AND reverted_at IS NULL",
    )
    .bind(m.s)
    .bind(m.t)
    .fetch_one(&pool)
    .await
    .expect("one live merge record");
    assert_eq!(dis["title"]["merged"], "A working title");
    let ev = events(&pool, "paper.widened").await;
    assert_eq!(
        ev.last().expect("event")["papers_merged"][0]["merge_id"],
        merge_id.to_string()
    );

    // The redirect: A's group resolves the old id; a stranger learns nothing.
    assert_eq!(merged_into(&pool, &[m.ga], m.s).await, Some(m.t));
    assert_eq!(merged_into(&pool, &[], m.s).await, None);
    assert_eq!(merged_into(&pool, &[m.ga], m.t).await, None, "not merged");
}

/// The unresolved-key mark of `paper` (376), as `(marked_at, audit_id)`.
async fn unresolved_mark(pool: &PgPool, paper: Uuid) -> Option<(String, Uuid)> {
    sqlx::query_as("SELECT marked_at::text, audit_id FROM paper_key_unresolved WHERE paper_id = $1")
        .bind(paper)
        .fetch_optional(pool)
        .await
        .expect("unresolved mark")
}

/// The merge reverts cleanly: the copy's key and its unresolved-key mark,
/// every moved edge and the closed assertion come back, the redirect stops
/// answering, a second revert is refused, and the application role cannot
/// call it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_merge_reverts_cleanly(pool: PgPool) {
    let m = seed_private_copy_of_a_public_document(&pool).await;
    ingest_asserts(&pool, m.s, m.p, m.a).await;
    ingest_record(&pool, m.s, m.p, m.a, false).await;
    sqlx::query("SELECT public.epigraph_mark_paper_key_unresolved($1, 'no resolver answers')")
        .bind(m.s)
        .execute(&pool)
        .await
        .expect("mark the copy's key unresolved");
    let mark = unresolved_mark(&pool, m.s).await;
    assert!(mark.is_some(), "CALIBRATION: marked");
    let before_s = edges_naming(&pool, m.s).await;
    let before_t = edges_naming(&pool, m.t).await;
    publicize(&pool, m.a, &[m.x]).await;
    assert_eq!(
        unresolved_mark(&pool, m.s).await,
        None,
        "CALIBRATION: the retirement's re-key cleared the mark"
    );
    let (merge_id, closed): (Uuid, i64) = sqlx::query_as(
        "SELECT id, (SELECT count(*) FROM jsonb_object_keys(closed_edges)) \
           FROM paper_merges WHERE merged_paper_id = $1",
    )
    .bind(m.s)
    .fetch_one(&pool)
    .await
    .expect("merge record");
    assert!(
        closed >= 1,
        "CALIBRATION: A's parallel assertion was closed"
    );

    let refused = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let r = sqlx::query("SELECT public.epigraph_revert_paper_merge($1, 'rollback')")
            .bind(merge_id)
            .execute(&mut *conn)
            .await;
        (conn, r.is_err())
    })
    .await;
    assert!(refused, "the application role may not revert a merge");

    let report: serde_json::Value =
        sqlx::query_scalar("SELECT public.epigraph_revert_paper_merge($1, 'different_documents')")
            .bind(merge_id)
            .fetch_one(&pool)
            .await
            .expect("revert");
    assert_eq!(report["edges_left"], 0, "{report}");
    assert_eq!(report["edges_reopened"], closed, "{report}");
    assert_eq!(doi_of(&pool, m.s).await, "10.5555/merge-doc");
    assert_eq!(unresolved_mark(&pool, m.s).await, mark, "the mark is back");
    assert_eq!(edges_naming(&pool, m.s).await, before_s);
    assert_eq!(edges_naming(&pool, m.t).await, before_t);
    let in_force_on_s: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(m.s)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        in_force_on_s,
        before_s - 1,
        "all but the authorship edge are the paper's own"
    );
    assert_eq!(merged_into(&pool, &[m.ga], m.s).await, None);
    // The edges moved back onto the private copy are narrowed with it: none
    // stays public (the re-point trigger meets each with the group row).
    let public_on_s: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE ((source_type = 'paper' AND source_id = $1) \
              OR (target_type = 'paper' AND target_id = $1)) \
            AND visibility <> 'group'",
    )
    .bind(m.s)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        public_on_s, 0,
        "no edge on the restored private copy is public"
    );
    let owners_on_s: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT owner_group_id FROM edges \
          WHERE (source_type = 'paper' AND source_id = $1) \
             OR (target_type = 'paper' AND target_id = $1)",
    )
    .bind(m.s)
    .fetch_all(&pool)
    .await
    .expect("owners");
    assert_eq!(
        owners_on_s,
        vec![m.ga],
        "every edge on the copy is A's again"
    );

    let err = sqlx::query("SELECT public.epigraph_revert_paper_merge($1, 'rollback')")
        .bind(merge_id)
        .execute(&pool)
        .await
        .expect_err("a second revert is refused");
    assert!(format!("{err:?}").contains("PTM03"), "{err:?}");
}

/// A licensed private copy is never moved onto another row's key: the act
/// still publicizes its claims, and keeps the copy, saying why.
#[sqlx::test(migrations = "../../migrations")]
async fn a_licensed_private_copy_is_kept(pool: PgPool) {
    let m = seed_private_copy_of_a_public_document(&pool).await;
    sqlx::query("UPDATE papers SET licence = 'CC-BY-4.0' WHERE id = $1")
        .bind(m.s)
        .execute(&pool)
        .await
        .expect("licence the copy");
    assert_eq!(
        publicize(&pool, m.a, &[m.x]).await,
        vec![(m.x, "publicized".to_string())]
    );
    assert_eq!(doi_of(&pool, m.s).await, "10.5555/merge-doc");
    assert_eq!(tenancy(&pool, m.s).await, ("group".to_string(), m.ga));
    let ev = events(&pool, "paper.widened").await;
    assert_eq!(
        ev.last().expect("event")["papers_kept"][0]["why"],
        "licensed"
    );
}

/// A private copy with an edge to the target row is kept, not merged: the
/// re-point would make that edge a self-edge on the survivor, and its revert
/// could not tell which end moved.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_copy_with_an_edge_to_the_target_row_is_kept(pool: PgPool) {
    let m = seed_private_copy_of_a_public_document(&pool).await;
    edge(&pool, (m.s, "paper"), (m.t, "paper"), "cites").await;
    let before_s = edges_naming(&pool, m.s).await;
    assert_eq!(
        publicize(&pool, m.a, &[m.x]).await,
        vec![(m.x, "publicized".to_string())]
    );
    assert_eq!(doi_of(&pool, m.s).await, "10.5555/merge-doc");
    assert_eq!(tenancy(&pool, m.s).await, ("group".to_string(), m.ga));
    assert_eq!(edges_naming(&pool, m.s).await, before_s, "no edge moved");
    let merges: i64 = sqlx::query_scalar("SELECT count(*) FROM paper_merges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(merges, 0);
    let ev = events(&pool, "paper.widened").await;
    let kept = &ev.last().expect("event")["papers_kept"][0];
    assert_eq!(kept["why"], "edge_to_target", "{kept}");
    assert_eq!(kept["target_paper_id"], m.t.to_string(), "{kept}");
}

/// A share into a team that already holds the document merges the sharer's
/// personal copy into the team's row.
#[sqlx::test(migrations = "../../migrations")]
async fn sharing_into_a_team_that_holds_the_document_merges_into_its_row(pool: PgPool) {
    let (a, home) = fixture::seed_human_operator(&pool, "merge-share-a").await;
    let team = team_with_writer(&pool, a).await;
    let doi = "10.5555/merge-team-doc";
    let team_row = paper(&pool, doi, "group", team).await;
    let s = paper(&pool, doi, "group", home).await;
    let c = fixture::seed_group_claim(&pool, a, home, "a draft finding").await;
    let e = edge(&pool, (s, "paper"), (c, "claim"), "asserts").await;

    let out = share(&pool, a, &[c], team).await;
    assert_eq!(out, vec![(c, "shared".to_string())]);
    let moved: (Uuid, String, Uuid) = sqlx::query_as(
        "SELECT source_id, visibility::text, owner_group_id FROM edges WHERE id = $1",
    )
    .bind(e)
    .fetch_one(&pool)
    .await
    .expect("edge");
    assert_eq!(moved, (team_row, "group".to_string(), team));
    assert_eq!(doi_of(&pool, s).await, format!("urn:epigraph:merged:{s}"));
    assert_eq!(merged_into(&pool, &[home, team], s).await, Some(team_row));
}

// ===========================================================================
// 4. The undo
// ===========================================================================

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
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

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// The `public` catalog by name: relations, functions (whole definition,
/// owner and ACL), policies, triggers and constraints.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// `docs/runbooks/406-undo.sql` returns the catalog to what it was below 406
/// (370's two acts byte for byte with owner and ACL, everything 406 added
/// dropped), and a second run changes nothing. Mutation: a re-statement or a
/// DROP removed from the undo, or one character of a re-stated body edited,
/// leaves an entry in the diff. Migrated through 406 only, so a later
/// migration's objects (which the undo does not touch) are not in the diff.
#[sqlx::test(migrations = false)]
async fn the_406_undo_returns_the_catalog_below_406(pool: PgPool) {
    migrate(&pool, &up_to(405)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(406)).await;
    let through = catalog(&pool).await;
    assert!(
        through.iter().any(|e| e.starts_with("rel paper_merges ")),
        "CALIBRATION: 406 is applied"
    );
    let undo = repo_file("docs/runbooks/406-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 406"
        );
    }
}

/// The undo refuses, changing nothing, while a merge is not reverted.
#[sqlx::test(migrations = "../../migrations")]
async fn the_406_undo_refuses_while_a_merge_is_live(pool: PgPool) {
    let m = seed_private_copy_of_a_public_document(&pool).await;
    publicize(&pool, m.a, &[m.x]).await;
    // 475 re-states 406's follower, so its undo runs first, before it 476's,
    // before that 479's, before that 484's, 554's, 503's, 516's and 517's, and first of all 570's, 569's, 545's and 544's.
    for undo in [
        "570", "569", "545", "544", "517", "516", "503", "554", "484", "479", "476", "475",
    ] {
        sqlx::raw_sql(&repo_file(&format!("docs/runbooks/{undo}-undo.sql")))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{undo}'s undo: {e}"));
    }
    let before = catalog(&pool).await;
    let err = sqlx::raw_sql(&repo_file("docs/runbooks/406-undo.sql"))
        .execute(&pool)
        .await
        .expect_err("a live merge blocks the undo");
    assert!(format!("{err:?}").contains("not reverted"), "{err:?}");
    assert_eq!(catalog(&pool).await, before, "nothing was changed");
}

/// Backlog 34864fb5's DONE line, end to end: two groups' private ingests of
/// one document give two rows; publicizing both gives ONE public row holding
/// both ingests' provenance (the first copy widens in place, the second merges
/// into it).
#[sqlx::test(migrations = "../../migrations")]
async fn two_groups_private_copies_publicized_become_one_public_row(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "done-a").await;
    let (b, gb) = fixture::seed_human_operator(&pool, "done-b").await;
    let doi = "10.5555/two-teams-doc";
    let sa = paper(&pool, doi, "group", ga).await;
    let sb = paper(&pool, doi, "group", gb).await;
    let xa = fixture::seed_group_claim(&pool, a, ga, "A's reading").await;
    let xb = fixture::seed_group_claim(&pool, b, gb, "B's reading").await;
    ingest_asserts(&pool, sa, xa, a).await;
    ingest_asserts(&pool, sb, xb, b).await;
    paper_record(&pool, sa, a).await;
    paper_record(&pool, sb, b).await;
    assert_eq!(reads(&pool, &[ga], "papers", &[sa, sb]).await, 1);
    assert_eq!(reads(&pool, &[gb], "papers", &[sa, sb]).await, 1);

    publicize(&pool, a, &[xa]).await;
    publicize(&pool, b, &[xb]).await;

    let public_rows: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1 AND visibility = 'public'")
            .bind(doi)
            .fetch_all(&pool)
            .await
            .expect("public rows");
    assert_eq!(
        public_rows,
        vec![sa],
        "one public row: A's, widened in place"
    );
    let mut ingesters: Vec<Uuid> =
        sqlx::query_scalar("SELECT ingested_by FROM paper_ingest_records WHERE paper_id = $1")
            .bind(sa)
            .fetch_all(&pool)
            .await
            .expect("records");
    ingesters.sort();
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(ingesters, both, "both ingests' provenance on the one row");
    assert_eq!(edges_naming(&pool, sb).await, 0);
    assert_eq!(reads(&pool, &[], "papers", &[sa]).await, 1);
}
