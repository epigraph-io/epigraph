//! B4: an un-mark puts a dedup back exactly.
//!
//! A mark followed by an un-mark (from the repair's revert record) must leave
//! every edge, BBA, frame binding and the duplicate's own row as they were
//! before the mark: edges re-pointed back, the collision-retracted edge in
//! force again with its deleted BBA restored (same id, same tenancy), moved
//! and pooled BBAs back on the duplicate with their old tenancy, the frame
//! binding the repair added to the canonical gone. The identity edge is the
//! one row that stays, retracted, as the record that the mark happened.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::ClaimId;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, DuplicateProvenance, FrameRepository, MassFunctionRepository};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The bypass viewer a privileged (harness superuser) session acts with.
async fn bypass_viewer(pool: &PgPool) -> fixture::BypassViewer {
    fixture::bypass(pool).await.1
}

async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Uuid) {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(agent.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// A public claim its writer's group owns: the shape the write path gives a
/// claim its own author submits publicly.
async fn public_claim_owned_by(pool: &PgPool, agent: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("unmark fixture {tag}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim owned by a group");
    id
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, rel: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', $4)",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .bind(rel)
    .execute(pool)
    .await
    .expect("seed edge");
    id
}

async fn bba(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Option<Uuid>,
    perspective: Option<Uuid>,
    m: serde_json::Value,
) -> Uuid {
    match perspective {
        Some(edge) => {
            MassFunctionRepository::store_in_slot(
                pool,
                claim,
                frame,
                agent,
                epigraph_db::BbaSlot::Edge(edge),
                &m,
                None,
                Some("test"),
                None,
                None,
                "unknown",
                None,
            )
            .await
        }
        None => {
            MassFunctionRepository::store_with_perspective(
                pool,
                claim,
                frame,
                agent,
                None,
                &m,
                None,
                Some("test"),
                None,
                None,
                "unknown",
                None,
            )
            .await
        }
    }
    .expect("store bba")
}

/// Every row a dedup can touch around `claims`, as comparable tuples. The
/// dedup identity edge is left out: it is the one row an un-mark keeps.
async fn snapshot(pool: &PgPool, claims: &[Uuid]) -> Vec<String> {
    let mut out: Vec<String> = sqlx::query_scalar(
        "SELECT format('edge %s %s->%s %s in_force=%s %s/%s', id, source_id, target_id, \
                       relationship, valid_to IS NULL, visibility, owner_group_id) \
           FROM edges \
          WHERE (source_id = ANY($1) OR target_id = ANY($1)) \
            AND NOT (relationship = 'same_as' AND properties ? 'dedup') \
          ORDER BY id",
    )
    .bind(claims)
    .fetch_all(pool)
    .await
    .expect("edges");
    out.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT format('bba %s on %s frame %s agent %s persp %s slot %s %s masses %s %s/%s \
                            wo=%s', \
                           id, claim_id, frame_id, source_agent_id, perspective_id, slot_kind, \
                           slot_id, masses, visibility, owner_group_id, writer_owned) \
               FROM mass_functions WHERE claim_id = ANY($1) \
                 OR (slot_kind = 'edge' \
                     AND slot_id IN (SELECT id FROM edges \
                                      WHERE source_id = ANY($1) OR target_id = ANY($1))) \
              ORDER BY id",
        )
        .bind(claims)
        .fetch_all(pool)
        .await
        .expect("bbas"),
    );
    out.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT format('frame %s %s idx %s', claim_id, frame_id, hypothesis_index) \
               FROM claim_frames WHERE claim_id = ANY($1) ORDER BY claim_id, frame_id",
        )
        .bind(claims)
        .fetch_all(pool)
        .await
        .expect("frames"),
    );
    out.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT format('claim %s supersedes %s current %s labels %s', \
                           id, supersedes, is_current, labels) \
               FROM claims WHERE id = ANY($1) ORDER BY id",
        )
        .bind(claims)
        .fetch_all(pool)
        .await
        .expect("claims"),
    );
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn mark_then_unmark_restores_every_row_the_dedup_touched(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "author").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "other-writer").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    // Owned by a's group (the canonical is world-owned), so every BBA moved
    // onto the canonical changes tenancy (writer-owned) and the snapshot's
    // tenancy columns see whether the un-mark puts it back.
    let dup = public_claim_owned_by(&pool, a, ga, "duplicate").await;
    let supporter = fixture::seed_public_claim(&pool, b, "supporter").await;
    let supported = fixture::seed_public_claim(&pool, b, "supported").await;
    let diamond = fixture::seed_public_claim(&pool, b, "diamond source").await;
    sqlx::query("UPDATE claims SET labels = ARRAY['an-index-family'] WHERE id = $1")
        .bind(dup)
        .execute(&pool)
        .await
        .expect("label the duplicate");
    let frame = FrameRepository::create(
        &pool,
        "binary_truth",
        None,
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("frame")
    .id;
    FrameRepository::assign_claim(&pool, dup, frame, Some(0))
        .await
        .expect("bind dup");
    let m = serde_json::json!({"0": 0.6, "0,1": 0.4});

    // Retargeted (and its BBA moved), re-sourced, collision-retracted (and its
    // BBA deleted), pooled, and kept (the canonical already counts agent a).
    let e_in = edge(&pool, supporter, dup, "supports").await;
    bba(&pool, dup, frame, Some(b), Some(e_in), m.clone()).await;
    let e_out = edge(&pool, dup, supported, "supports").await;
    bba(&pool, supported, frame, Some(a), Some(e_out), m.clone()).await;
    let e_dia_dup = edge(&pool, diamond, dup, "corroborates").await;
    edge(&pool, diamond, canonical, "corroborates").await;
    bba(&pool, dup, frame, Some(b), Some(e_dia_dup), m.clone()).await;
    let pooled = bba(&pool, dup, frame, None, None, m.clone()).await;
    bba(&pool, dup, frame, Some(a), None, m.clone()).await;
    bba(&pool, canonical, frame, Some(a), None, m).await;

    let claims = [canonical, dup, supporter, supported, diamond];
    let before = snapshot(&pool, &claims).await;

    let mut conn = pool.acquire().await.expect("acquire");
    let repair = ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
        &DuplicateProvenance::new("test", DuplicateProvenance::RULE_CALLER_ASSERTED),
    )
    .await
    .expect("mark");
    // Calibration: the mark changed every class of row the snapshot covers.
    assert_eq!(repair.retargeted_edges, vec![e_in]);
    assert_eq!(repair.retracted_edges, vec![e_dia_dup]);
    assert_eq!(repair.resourced_edges.len(), 1);
    assert_eq!(repair.pooled_bbas.len(), 1);
    assert_eq!(repair.kept_on_duplicate.len(), 1);
    assert_eq!(repair.revert.copied_frames, vec![frame]);
    assert_eq!(repair.revert.deleted_bbas.len(), 1);
    let marked = snapshot(&pool, &claims).await;
    assert_ne!(before, marked, "the mark must change the snapshot");
    let wo: (Uuid, bool) =
        sqlx::query_as("SELECT claim_id, writer_owned FROM mass_functions WHERE id = $1")
            .bind(pooled)
            .fetch_one(&pool)
            .await
            .expect("pooled row");
    assert_eq!(
        wo,
        (canonical, true),
        "calibration: the move changed the row's tenancy"
    );

    let (unmarked, reversal) = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(dup),
        &repair.revert,
    )
    .await
    .expect("unmark");
    assert_eq!(unmarked.canonical, canonical);
    assert_eq!(Some(unmarked.identity_edge), repair.revert.identity_edge);
    assert!(
        reversal.drifted.is_empty(),
        "nothing drifted: {:?}",
        reversal.drifted
    );

    let after = snapshot(&pool, &claims).await;
    let lost: Vec<&String> = before.iter().filter(|r| !after.contains(r)).collect();
    let gained: Vec<&String> = after.iter().filter(|r| !before.contains(r)).collect();
    assert!(
        lost.is_empty() && gained.is_empty(),
        "mark -> unmark is not the identity.\nmissing: {lost:#?}\nextra: {gained:#?}"
    );

    let (in_force, props): (bool, serde_json::Value) =
        sqlx::query_as("SELECT valid_to IS NULL, properties FROM edges WHERE id = $1")
            .bind(unmarked.identity_edge)
            .fetch_one(&pool)
            .await
            .expect("identity edge");
    assert!(!in_force, "the identity edge stays, retracted");
    assert_eq!(props["dedup"]["tool"], "test");

    // The duplicate can be marked again, and that mark has its own identity
    // edge and its own record.
    let again = ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
        &DuplicateProvenance::new("test", DuplicateProvenance::RULE_CALLER_ASSERTED),
    )
    .await
    .expect("re-mark after unmark");
    assert_ne!(again.revert.identity_edge, repair.revert.identity_edge);
    // And the first mark's record no longer matches the duplicate.
    let err = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(dup),
        &repair.revert,
    )
    .await
    .expect_err("a stale record is refused");
    assert!(format!("{err:?}").contains("another mark"), "{err:?}");
    let (sup, cur): (Option<Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .expect("dup");
    assert_eq!(
        (sup, cur),
        (Some(canonical), false),
        "the refusal left the second mark"
    );
}

/// Only a dedup-marked duplicate can be un-marked: a current claim, and a
/// claim retired by a consolidation (which has `supersedes` set and is not
/// current, exactly like a duplicate, but has no identity edge), are refused
/// with nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn unmark_refuses_a_claim_no_dedup_marked(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let current = fixture::seed_public_claim(&pool, a, "a current claim").await;
    let s1 = fixture::seed_public_claim(&pool, a, "source one").await;
    let s2 = fixture::seed_public_claim(&pool, a, "source two").await;
    let merged = ClaimRepository::consolidate(
        &pool,
        &[s1, s2],
        "the merged claim",
        0.5,
        epigraph_db::ConsolidateMode::Merge,
        "test",
        a,
    )
    .await
    .expect("consolidate");
    let (sup, cur): (Option<Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(s1)
            .fetch_one(&pool)
            .await
            .expect("source");
    assert_eq!(
        (sup, cur),
        (Some(merged.merged_id), false),
        "calibration: looks marked"
    );

    let mut conn = pool.acquire().await.expect("acquire");
    for (what, id) in [("a current claim", current), ("a consolidated source", s1)] {
        let err = ClaimRepository::unmark_duplicate_act_conn(
            &mut conn,
            &*bypass_viewer(&pool).await,
            ClaimId::from_uuid(id),
        )
        .await
        .expect_err(what);
        assert!(
            format!("{err:?}").contains("nothing was written"),
            "{what}: {err:?}"
        );
    }
    let (sup, cur): (Option<Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(s1)
            .fetch_one(&pool)
            .await
            .expect("source");
    assert_eq!((sup, cur), (Some(merged.merged_id), false), "untouched");
}

/// The un-mark's act lands on the writer's stamped application session for a
/// group-private duplicate and for a public one (whose identity edge the
/// writer wrote between two public claims), and is refused for a stranger.
#[sqlx::test(migrations = "../../migrations")]
async fn the_unmark_act_lands_on_the_app_role_for_the_writer_only(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let pairs = [
        (
            fixture::seed_group_claim(&pool, w, g, "group dup").await,
            fixture::seed_group_claim(&pool, w, g, "group canonical").await,
        ),
        (
            public_claim_owned_by(&pool, w, g, "public dup").await,
            public_claim_owned_by(&pool, w, g, "public canonical").await,
        ),
    ];
    let p = pool.clone();
    let results = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut out = Vec::new();
        for (dup, canonical) in pairs {
            stamp(&mut conn, &p, w).await;
            ClaimRepository::mark_duplicate_act_conn(
                &mut conn,
                ClaimId::from_uuid(dup),
                ClaimId::from_uuid(canonical),
            )
            .await
            .expect("the writer marks");
            stamp(&mut conn, &p, stranger).await;
            let stranger_viewer = Viewer::resolve(&p, stranger).await.expect("viewer");
            let by_stranger = ClaimRepository::unmark_duplicate_act_conn(
                &mut conn,
                &stranger_viewer,
                ClaimId::from_uuid(dup),
            )
            .await;
            let after_stranger: (Option<Uuid>, bool) =
                sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
                    .bind(dup)
                    .fetch_one(&p)
                    .await
                    .expect("dup");
            assert_eq!(
                after_stranger,
                (Some(canonical), false),
                "a stranger's refused un-mark wrote nothing"
            );
            stamp(&mut conn, &p, w).await;
            let writer_viewer = Viewer::resolve(&p, w).await.expect("viewer");
            let by_writer = ClaimRepository::unmark_duplicate_act_conn(
                &mut conn,
                &writer_viewer,
                ClaimId::from_uuid(dup),
            )
            .await;
            out.push((dup, by_stranger.is_err(), by_writer));
        }
        (conn, out)
    })
    .await;
    for (dup, stranger_refused, by_writer) in results {
        assert!(stranger_refused, "a stranger cannot un-mark {dup}");
        let unmarked = by_writer.expect("the writer un-marks its own duplicate on the app role");
        let retracted: bool =
            sqlx::query_scalar("SELECT valid_to IS NOT NULL FROM edges WHERE id = $1")
                .bind(unmarked.identity_edge)
                .fetch_one(&pool)
                .await
                .expect("identity edge");
        assert!(retracted, "the act retracted the identity edge");
        let (sup, cur): (Option<Uuid>, bool) =
            sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
                .bind(dup)
                .fetch_one(&pool)
                .await
                .expect("dup");
        assert_eq!((sup, cur), (None, true));
    }
}

/// A collision-retracted edge comes back only while its retraction is still
/// the repair's. If a later write re-decided it (here: reinstated, then
/// retracted again by its owner at a different moment), the un-mark leaves it
/// retracted and reports it drifted, rather than resurrecting a withdrawal.
#[sqlx::test(migrations = "../../migrations")]
async fn unmark_does_not_resurrect_an_edge_retracted_again_after_the_mark(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "other-writer").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let diamond = fixture::seed_public_claim(&pool, b, "diamond source").await;
    let e_dup = edge(&pool, diamond, dup, "corroborates").await;
    edge(&pool, diamond, canonical, "corroborates").await;
    let frame = FrameRepository::create(
        &pool,
        "binary_truth",
        None,
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("frame")
    .id;
    let e_dup_bba = bba(
        &pool,
        dup,
        frame,
        Some(b),
        Some(e_dup),
        serde_json::json!({"0": 0.6, "0,1": 0.4}),
    )
    .await;

    let mut conn = pool.acquire().await.expect("acquire");
    let repair = ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
        &DuplicateProvenance::new("test", DuplicateProvenance::RULE_CALLER_ASSERTED),
    )
    .await
    .expect("mark");
    assert_eq!(repair.retracted_edges, vec![e_dup], "calibration");
    sqlx::query("UPDATE edges SET valid_to = valid_to + interval '1 minute' WHERE id = $1")
        .bind(e_dup)
        .execute(&pool)
        .await
        .expect("a later, different retraction");

    let (_, reversal) = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(dup),
        &repair.revert,
    )
    .await
    .expect("unmark");
    let in_force: bool = sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(e_dup)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert!(!in_force, "a later retraction is not the repair's to undo");
    let restored: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE id = $1")
        .bind(e_dup_bba)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(
        restored, 0,
        "no BBA is restored onto an edge that stays retracted"
    );
    let mut expected = vec![e_dup, e_dup_bba];
    expected.sort_unstable();
    assert_eq!(reversal.drifted, expected);
}

/// Chained dedups, the normal case for a repeated dedup run: D1 is marked onto
/// C1, then C1 itself onto C2. D1's identity edge must keep naming the claim
/// D1 supersedes (C1) rather than following C1's repair onto C2; un-marking D1
/// while C1 is retired is refused with the order to follow; un-marking C1 and
/// then D1 restores everything.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_of_dedups_unmarks_in_reverse_order(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "other-writer").await;
    let c2 = fixture::seed_public_claim(&pool, a, "newest canonical").await;
    let c1 = fixture::seed_public_claim(&pool, a, "first canonical").await;
    let d1 = fixture::seed_public_claim(&pool, a, "first duplicate").await;
    let supporter = fixture::seed_public_claim(&pool, b, "supporter").await;
    let e = edge(&pool, supporter, d1, "supports").await;
    let claims = [c2, c1, d1, supporter];
    let before = snapshot(&pool, &claims).await;
    let prov = DuplicateProvenance::new("test", DuplicateProvenance::RULE_CALLER_ASSERTED);

    let mut conn = pool.acquire().await.expect("acquire");
    let r1 = ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(d1),
        ClaimId::from_uuid(c1),
        &prov,
    )
    .await
    .expect("mark d1 onto c1");
    let r2 = ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(c1),
        ClaimId::from_uuid(c2),
        &prov,
    )
    .await
    .expect("mark c1 onto c2");
    let target: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(r1.revert.identity_edge.expect("d1's identity edge"))
        .fetch_one(&pool)
        .await
        .expect("identity edge");
    assert_eq!(
        target, c1,
        "d1's identity edge keeps naming the claim it supersedes"
    );
    let on: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert_eq!(
        on, c2,
        "calibration: the supporter's edge followed the chain to c2"
    );

    let err = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(d1),
        &r1.revert,
    )
    .await
    .expect_err("d1 cannot be un-marked while c1 is retired");
    assert!(format!("{err:?}").contains("first"), "{err:?}");

    ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(c1),
        &r2.revert,
    )
    .await
    .expect("un-mark c1");
    let (_, reversal) = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(d1),
        &r1.revert,
    )
    .await
    .expect("then un-mark d1");
    assert!(reversal.drifted.is_empty(), "{:?}", reversal.drifted);
    let after = snapshot(&pool, &claims).await;
    let lost: Vec<&String> = before.iter().filter(|r| !after.contains(r)).collect();
    let gained: Vec<&String> = after.iter().filter(|r| !before.contains(r)).collect();
    assert!(
        lost.is_empty() && gained.is_empty(),
        "the chain is not undone.\nmissing: {lost:#?}\nextra: {gained:#?}"
    );
}

/// The reverse path over a pair-unique relationship (backlog d639d492).
/// `shifted_to`'s pair index (migration 358) is direction-agnostic, so the
/// mark's repair retracts `dup→third` rather than re-point it onto the pair
/// `third→canonical` already holds, and re-points `earlier→dup` onto the
/// canonical. The un-mark moves `earlier→canonical` back and brings the
/// retracted `dup→third` back into force: every row is as before the mark,
/// no reversed or duplicate succession was ever written, and no step trips
/// the index.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shifted_to_pair_collision_marks_and_unmarks_exactly(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "ceiling 900/s").await;
    let dup = fixture::seed_public_claim(&pool, a, "ceiling 900 per second").await;
    let third = fixture::seed_public_claim(&pool, a, "ceiling 1500/s").await;
    let earlier = fixture::seed_public_claim(&pool, a, "ceiling 400/s").await;
    let dup_side = edge(&pool, dup, third, "shifted_to").await;
    edge(&pool, third, canonical, "shifted_to").await;
    let incoming = edge(&pool, earlier, dup, "shifted_to").await;
    let claims = [canonical, dup, third, earlier];
    let before = snapshot(&pool, &claims).await;

    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(
        repair.retracted_edges,
        vec![dup_side],
        "the pair guard retracts the dup-side edge"
    );
    assert_eq!(repair.retargeted_edges, vec![incoming]);
    let marked = snapshot(&pool, &claims).await;
    assert_ne!(before, marked, "calibration: the mark changed the snapshot");

    let reversal = unmark(&pool, dup, &repair.revert).await;
    assert!(reversal.drifted.is_empty(), "{:?}", reversal.drifted);
    let after = snapshot(&pool, &claims).await;
    let lost: Vec<&String> = before.iter().filter(|r| !after.contains(r)).collect();
    let gained: Vec<&String> = after.iter().filter(|r| !before.contains(r)).collect();
    assert!(
        lost.is_empty() && gained.is_empty(),
        "mark -> unmark is not the identity.\nmissing: {lost:#?}\nextra: {gained:#?}"
    );
}

async fn bba_tenancy(pool: &PgPool, id: Uuid) -> (Uuid, String, Uuid, bool) {
    sqlx::query_as(
        "SELECT claim_id, visibility::text, owner_group_id, writer_owned \
           FROM mass_functions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("bba")
}

async fn mark(pool: &PgPool, dup: Uuid, canonical: Uuid) -> epigraph_db::DedupRepair {
    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::mark_duplicate_with_repair_attributed_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
        &DuplicateProvenance::new("test", DuplicateProvenance::RULE_CALLER_ASSERTED),
    )
    .await
    .expect("mark")
}

async fn unmark(
    pool: &PgPool,
    dup: Uuid,
    record: &epigraph_db::DedupRevert,
) -> epigraph_db::DedupReversal {
    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut conn,
        &*bypass_viewer(pool).await,
        ClaimId::from_uuid(dup),
        record,
    )
    .await
    .expect("unmark")
    .1
}

/// A BBA returns to the duplicate with the tenancy the record kept only while
/// that is still the duplicate's audience: a duplicate that went private after
/// the mark gets its returned row as the claim's own (group, its group, not
/// writer-owned), never a public row on a private claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_returned_bba_takes_the_duplicates_audience_if_it_narrowed(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, author, "world canonical").await;
    let dup = public_claim_owned_by(&pool, w, g, "duplicate").await;
    let frame = FrameRepository::create(
        &pool,
        "binary_truth",
        None,
        &["TRUE".into(), "FALSE".into()],
    )
    .await
    .expect("frame")
    .id;
    let row = bba(
        &pool,
        dup,
        frame,
        Some(w),
        None,
        serde_json::json!({"0": 0.6, "0,1": 0.4}),
    )
    .await;
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(repair.pooled_bbas, vec![row], "calibration: pooled");
    assert_eq!(
        bba_tenancy(&pool, row).await,
        (canonical, "public".into(), g, true)
    );
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(dup)
        .execute(&pool)
        .await
        .expect("the duplicate goes private");
    let reversal = unmark(&pool, dup, &repair.revert).await;
    assert_eq!(reversal.returned_bbas, vec![row]);
    assert_eq!(
        bba_tenancy(&pool, row).await,
        (dup, "group".into(), g, false),
        "the returned row is the private claim's own"
    );
}

/// An edge re-pointed onto a group-private canonical is re-stamped private by
/// the edge tenancy trigger; re-pointed back, the trigger's no-widening arm
/// would keep it private. The un-mark gives it back the tenancy it had.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repointed_edge_gets_its_tenancy_back(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "other").await;
    let dup = public_claim_owned_by(&pool, w, g, "public duplicate").await;
    let canonical = fixture::seed_group_claim(&pool, w, g, "private canonical").await;
    let supporter = fixture::seed_public_claim(&pool, x, "public supporter").await;
    let e = edge(&pool, supporter, dup, "supports").await;
    let tenancy = |pool: PgPool| async move {
        sqlx::query_as::<_, (String, Uuid, Option<Uuid>)>(
            "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
        )
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("edge")
    };
    let before = tenancy(pool.clone()).await;
    assert_eq!(before.0, "public", "calibration: a public edge");
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(repair.retargeted_edges, vec![e]);
    assert_eq!(
        tenancy(pool.clone()).await.0,
        "group",
        "calibration: re-stamped private"
    );
    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(
        tenancy(pool.clone()).await,
        before,
        "the edge's own tenancy is back"
    );
}

/// A BBA the repair deleted cites an evidence row that is deleted after the
/// mark. The un-mark cannot restore it (its foreign key is gone): it reports
/// the row drifted and restores everything else, rather than failing forever.
#[sqlx::test(migrations = "../../migrations")]
async fn a_restore_whose_evidence_is_gone_drifts_instead_of_failing(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "other").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let diamond = fixture::seed_public_claim(&pool, b, "diamond").await;
    let e_dup = edge(&pool, diamond, dup, "corroborates").await;
    edge(&pool, diamond, canonical, "corroborates").await;
    let frame = FrameRepository::create(
        &pool,
        "binary_truth",
        None,
        &["TRUE".into(), "FALSE".into()],
    )
    .await
    .expect("frame")
    .id;
    let ev = fixture::seed_evidence(&pool, dup, "observation").await;
    let cited = MassFunctionRepository::store_in_slot(
        &pool,
        dup,
        frame,
        Some(b),
        epigraph_db::BbaSlot::Edge(e_dup),
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("test"),
        None,
        None,
        "unknown",
        Some(ev),
    )
    .await
    .expect("bba citing evidence");
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(
        repair.revert.deleted_bbas.len(),
        1,
        "calibration: deleted with its edge"
    );
    sqlx::query("DELETE FROM evidence WHERE id = $1")
        .bind(ev)
        .execute(&pool)
        .await
        .expect("the evidence row goes");
    let reversal = unmark(&pool, dup, &repair.revert).await;
    assert_eq!(reversal.drifted, vec![cited], "reported, not fatal");
    assert_eq!(
        reversal.unretracted_edges,
        vec![e_dup],
        "the rest is restored"
    );
}

/// The recorded edge tenancy is put back only where the trigger cannot derive
/// it (both endpoints public): if an endpoint went private after the mark, the
/// edge keeps the meet of its endpoints NOW, never a recorded group that would
/// show it to a group that may not read the endpoint.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repointed_edge_keeps_the_current_meet_when_an_endpoint_narrowed(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (x, h) = fixture::seed_agent_with_group(&pool, "other").await;
    let dup = fixture::seed_group_claim(&pool, w, g, "private duplicate").await;
    let canonical = fixture::seed_group_claim(&pool, w, g, "private canonical").await;
    let supporter = fixture::seed_public_claim(&pool, x, "public supporter").await;
    let e = edge(&pool, supporter, dup, "supports").await;
    let tenancy = |pool: PgPool| async move {
        sqlx::query_as::<_, (String, Uuid, Option<Uuid>)>(
            "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
        )
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("edge")
    };
    assert_eq!(
        tenancy(pool.clone()).await,
        ("group".into(), g, None),
        "calibration"
    );
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(repair.retargeted_edges, vec![e]);
    // The supporter goes private to another group after the mark.
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(supporter)
        .bind(h)
        .execute(&pool)
        .await
        .expect("the supporter narrows");
    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(
        tenancy(pool.clone()).await,
        ("group".into(), h, Some(g)),
        "co-owned by both groups (the trigger's meet), not the recorded G-only edge"
    );
}

/// A claim retired with a PLAIN `same_as` edge (no `dedup` key) to the claim it
/// supersedes is not a dedup-marked duplicate, and an unknown id is not found.
#[sqlx::test(migrations = "../../migrations")]
async fn unmark_refuses_a_plain_same_as_and_an_unknown_claim(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let target = fixture::seed_public_claim(&pool, a, "target").await;
    let retired = fixture::seed_public_claim(&pool, a, "retired").await;
    sqlx::query(
        "UPDATE claims SET supersedes = $2, is_current = false, embedding = NULL WHERE id = $1",
    )
    .bind(retired)
    .bind(target)
    .execute(&pool)
    .await
    .expect("retire");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'same_as')",
    )
    .bind(retired)
    .bind(target)
    .execute(&pool)
    .await
    .expect("a plain same_as");
    let mut conn = pool.acquire().await.expect("acquire");
    let err = ClaimRepository::unmark_duplicate_act_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(retired),
    )
    .await
    .expect_err("not a dedup mark");
    assert!(
        format!("{err:?}").contains("no dedup identity edge"),
        "{err:?}"
    );
    let err = ClaimRepository::unmark_duplicate_act_conn(
        &mut conn,
        &*bypass_viewer(&pool).await,
        ClaimId::from_uuid(Uuid::new_v4()),
    )
    .await
    .expect_err("unknown");
    assert!(
        matches!(err, epigraph_db::DbError::NotFound { .. }),
        "{err:?}"
    );
}

/// The reversal leaves alone, and reports, rows a later write changed: a frame
/// binding the canonical now needs for an input of its own, a pooled row a
/// later write moved elsewhere, and a re-pointed edge retracted since.
#[sqlx::test(migrations = "../../migrations")]
async fn unmark_reports_and_leaves_rows_a_later_write_changed(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "author").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "other").await;
    let (c, _) = fixture::seed_agent_with_group(&pool, "later writer").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = public_claim_owned_by(&pool, a, ga, "duplicate").await;
    let elsewhere = fixture::seed_public_claim(&pool, c, "elsewhere").await;
    let supporter = fixture::seed_public_claim(&pool, b, "supporter").await;
    let e = edge(&pool, supporter, dup, "supports").await;
    let frame = FrameRepository::create(
        &pool,
        "binary_truth",
        None,
        &["TRUE".into(), "FALSE".into()],
    )
    .await
    .expect("frame")
    .id;
    FrameRepository::assign_claim(&pool, dup, frame, Some(0))
        .await
        .expect("bind dup");
    let m = serde_json::json!({"0": 0.6, "0,1": 0.4});
    let moved_later = bba(&pool, dup, frame, Some(a), None, m.clone()).await;
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(repair.revert.copied_frames, vec![frame], "calibration");
    assert_eq!(repair.retargeted_edges, vec![e], "calibration");

    // Later writes: an input of the canonical's own on that frame; the pooled
    // row moved to another claim; the re-pointed edge retracted.
    bba(&pool, canonical, frame, Some(c), None, m).await;
    sqlx::query("UPDATE mass_functions SET claim_id = $2 WHERE id = $1")
        .bind(moved_later)
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("moved by a later write");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(e)
        .execute(&pool)
        .await
        .expect("retracted later");

    let reversal = unmark(&pool, dup, &repair.revert).await;
    for id in [frame, moved_later, e] {
        assert!(
            reversal.drifted.contains(&id),
            "{id} reported drifted: {:?}",
            reversal.drifted
        );
    }
    let bound: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM claim_frames WHERE claim_id = $1 AND frame_id = $2)",
    )
    .bind(canonical)
    .bind(frame)
    .fetch_one(&pool)
    .await
    .expect("binding");
    assert!(bound, "the canonical keeps the binding its own input needs");
    let on: Uuid = sqlx::query_scalar("SELECT claim_id FROM mass_functions WHERE id = $1")
        .bind(moved_later)
        .fetch_one(&pool)
        .await
        .expect("row");
    assert_eq!(
        on, elsewhere,
        "the moved row stays where the later write put it"
    );
    let target: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert_eq!(target, canonical, "a retracted edge is not re-pointed");
}

/// The BP factors `edges_auto_factor` minted from `edge` (migration 038 keys
/// each one to its edge in `properties.source_edge_id`), as their sorted
/// variable pairs.
async fn factors_of_edge(pool: &PgPool, edge: Uuid) -> Vec<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT variable_ids FROM factors WHERE properties->>'source_edge_id' = $1::text \
          ORDER BY id",
    )
    .bind(edge)
    .fetch_all(pool)
    .await
    .expect("factors")
}

fn sorted_pair(a: Uuid, b: Uuid) -> Vec<Uuid> {
    vec![a.min(b), a.max(b)]
}

/// A factor row as the BP engine reads it, every column but its id and
/// creation time: type, variables, potential, description, properties, frame.
type FactorRow = (
    String,
    Vec<Uuid>,
    serde_json::Value,
    Option<String>,
    serde_json::Value,
    Option<Uuid>,
);

/// Every factor keyed to `edge`, whole.
async fn factor_rows(pool: &PgPool, edge: Uuid) -> Vec<FactorRow> {
    sqlx::query_as(
        "SELECT factor_type, variable_ids, potential, description, properties, frame_id \
           FROM factors WHERE properties->>'source_edge_id' = $1::text ORDER BY id",
    )
    .bind(edge)
    .fetch_all(pool)
    .await
    .expect("factor rows")
}

/// The one factor keyed to `edge`'s `potential[key]`.
async fn strength_of(pool: &PgPool, edge: Uuid, key: &str) -> Option<f64> {
    let rows = factor_rows(pool, edge).await;
    assert_eq!(rows.len(), 1, "one factor keyed to edge {edge}");
    rows[0].2[key].as_f64()
}

/// An edge whose `properties` the insert trigger reads (the matcher override).
async fn edge_with_props(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    rel: &str,
    props: serde_json::Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .bind(props)
    .fetch_one(pool)
    .await
    .expect("seed edge with properties")
}

/// Retiring the duplicate deletes every BP factor naming it
/// (`claims_deactivate_factors`); the un-mark makes it current again and puts
/// its edges back by UPDATE, which `edges_auto_factor` (INSERT only) never
/// sees. So the reversal re-mints them, and each re-minted row must be the
/// row the insert trigger minted, column for column, on every branch of the
/// trigger: a directional edge each way, a mutual exclusion, a constant
/// strength, the cross-source matcher's clamped score override (both clamps
/// and a numeric string, which the trigger's cast accepts), a `CORROBORATES`
/// edge not tagged by the matcher (constant strength despite its score), and
/// a redundant copy the mark retracted rather than moved. The canonical's own
/// copy keeps its one factor.
#[sqlx::test(migrations = "../../migrations")]
async fn unmark_restores_the_duplicates_bp_factors(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let mut other = Vec::new();
    for tag in [
        "supporter",
        "supported",
        "rival",
        "variant",
        "high matcher",
        "low matcher",
        "string matcher",
        "manual corroborator",
        "twin",
    ] {
        other.push(fixture::seed_public_claim(&pool, a, tag).await);
    }
    let matcher = |score: serde_json::Value| serde_json::json!({"source": "cross_source_matcher", "score": score});
    let e_in = edge(&pool, other[0], dup, "supports").await;
    let e_out = edge(&pool, dup, other[1], "supports").await;
    let e_con = edge(&pool, dup, other[2], "contradicts").await;
    let e_var = edge(&pool, other[3], dup, "variant_of").await;
    let e_hi = edge_with_props(
        &pool,
        other[4],
        dup,
        "CORROBORATES",
        matcher(serde_json::json!(1.7)),
    )
    .await;
    let e_lo = edge_with_props(
        &pool,
        dup,
        other[5],
        "CORROBORATES",
        matcher(serde_json::json!(-0.5)),
    )
    .await;
    let e_str = edge_with_props(
        &pool,
        other[6],
        dup,
        "CORROBORATES",
        matcher(serde_json::json!("0.4")),
    )
    .await;
    let e_manual = edge_with_props(
        &pool,
        other[7],
        dup,
        "CORROBORATES",
        serde_json::json!({"score": 0.1}),
    )
    .await;
    let e_twin_dup = edge(&pool, other[8], dup, "supports").await;
    let e_twin_can = edge(&pool, other[8], canonical, "supports").await;
    let dup_edges = [
        e_in, e_out, e_con, e_var, e_hi, e_lo, e_str, e_manual, e_twin_dup,
    ];

    // Calibration: the insert trigger minted one row per edge, on each branch.
    let mut before = Vec::new();
    for e in dup_edges.iter().chain([&e_twin_can]) {
        let rows = factor_rows(&pool, *e).await;
        assert_eq!(
            rows.len(),
            1,
            "calibration: the trigger minted edge {e}'s factor"
        );
        before.push(rows);
    }
    assert_eq!(before[0][0].0, "directional_support");
    assert_eq!(before[2][0].0, "mutual_exclusion");
    assert_eq!(before[2][0].2, serde_json::json!({}));
    assert_eq!(strength_of(&pool, e_var, "strength").await, Some(0.65));
    assert_eq!(strength_of(&pool, e_hi, "strength").await, Some(1.0));
    assert_eq!(strength_of(&pool, e_lo, "strength").await, Some(0.0));
    assert_eq!(strength_of(&pool, e_str, "strength").await, Some(0.4));
    assert_eq!(strength_of(&pool, e_manual, "strength").await, Some(0.85));

    let repair = mark(&pool, dup, canonical).await;
    // Retiring the duplicate deleted each edge's factor naming it; the mark
    // re-minted one for every edge it moved, now naming the canonical
    // (backlog ddb231b7), and none for the copy it retracted.
    for (e, other_end) in dup_edges.iter().zip(&other) {
        let expected = if *e == e_twin_dup {
            Vec::new()
        } else {
            vec![sorted_pair(*other_end, canonical)]
        };
        assert_eq!(
            factors_of_edge(&pool, *e).await,
            expected,
            "calibration: after the mark, edge {e}'s factor names the canonical, never the duplicate"
        );
    }
    let twin_in_force: bool =
        sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
            .bind(e_twin_dup)
            .fetch_one(&pool)
            .await
            .expect("twin edge");
    assert!(
        !twin_in_force,
        "calibration: the mark retracted the duplicate's redundant copy"
    );

    unmark(&pool, dup, &repair.revert).await;
    for (e, rows) in dup_edges.iter().chain([&e_twin_can]).zip(&before) {
        assert_eq!(
            &factor_rows(&pool, *e).await,
            rows,
            "the un-mark re-mints edge {e}'s factor exactly as the insert trigger minted it"
        );
    }
    let on_canonical_pair: i64 =
        sqlx::query_scalar("SELECT count(*) FROM factors WHERE variable_ids = $1")
            .bind(sorted_pair(other[8], canonical))
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(
        on_canonical_pair, 1,
        "the canonical's own copy keeps one factor"
    );
}

/// A chain un-marked in reverse order: each edge follows the chain back, and
/// its factor follows the edge, on both sides of the duplicate. Un-marking c1
/// re-mints the incoming and the outgoing edge's factors on c1 (the edges are
/// on c1 then); un-marking d1 moves them on to d1, so those factors are stale
/// and go, and d1's are minted. No factor keyed to an edge is left naming a
/// claim the edge no longer touches.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_unmark_leaves_no_factor_on_a_claim_the_edge_left(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let c2 = fixture::seed_public_claim(&pool, a, "newest canonical").await;
    let c1 = fixture::seed_public_claim(&pool, a, "first canonical").await;
    let d1 = fixture::seed_public_claim(&pool, a, "first duplicate").await;
    let supporter = fixture::seed_public_claim(&pool, a, "supporter").await;
    let supported = fixture::seed_public_claim(&pool, a, "supported").await;
    let e = edge(&pool, supporter, d1, "supports").await;
    let e_out = edge(&pool, d1, supported, "supports").await;

    let r1 = mark(&pool, d1, c1).await;
    let r2 = mark(&pool, c1, c2).await;
    unmark(&pool, c1, &r2.revert).await;
    assert_eq!(
        factors_of_edge(&pool, e).await,
        vec![sorted_pair(supporter, c1)],
        "with the edge back on c1, c1 is in the factor graph through it"
    );
    assert_eq!(
        factors_of_edge(&pool, e_out).await,
        vec![sorted_pair(c1, supported)],
        "and through the outgoing edge"
    );
    unmark(&pool, d1, &r1.revert).await;
    assert_eq!(
        factors_of_edge(&pool, e).await,
        vec![sorted_pair(supporter, d1)],
        "the edge is on d1 again: one factor, on d1, and none left on c1"
    );
    assert_eq!(
        factors_of_edge(&pool, e_out).await,
        vec![sorted_pair(d1, supported)],
        "the outgoing edge too: re-sourced back, its factor on d1 and none on c1"
    );
}

/// The stale factor the chain un-mark deletes frees its `(type, pair)` slot
/// on the canonical. A parallel edge of the same factor type the canonical
/// gained meanwhile could not mint there (the unique slot was taken, and the
/// trigger's insert did nothing); it owns the slot now.
#[sqlx::test(migrations = "../../migrations")]
async fn a_freed_slot_on_the_canonical_goes_to_its_parallel_edge(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let c2 = fixture::seed_public_claim(&pool, a, "newest canonical").await;
    let c1 = fixture::seed_public_claim(&pool, a, "first canonical").await;
    let d1 = fixture::seed_public_claim(&pool, a, "first duplicate").await;
    let supporter = fixture::seed_public_claim(&pool, a, "supporter").await;
    let e = edge(&pool, supporter, d1, "supports").await;

    let r1 = mark(&pool, d1, c1).await;
    let r2 = mark(&pool, c1, c2).await;
    unmark(&pool, c1, &r2.revert).await;
    let parallel = edge(&pool, supporter, c1, "provides_evidence").await;
    assert!(
        factors_of_edge(&pool, parallel).await.is_empty(),
        "calibration: the slot was held by the un-marked edge's factor"
    );
    unmark(&pool, d1, &r1.revert).await;
    assert_eq!(
        factors_of_edge(&pool, e).await,
        vec![sorted_pair(supporter, d1)]
    );
    assert_eq!(
        factors_of_edge(&pool, parallel).await,
        vec![sorted_pair(supporter, c1)],
        "the freed slot on the canonical is re-minted for its parallel edge"
    );
}

/// The un-mark rebuilds the duplicate's factors and the slots it frees on the
/// canonical, and nothing else: a canonical edge whose factor something else
/// removed (here a `decomposes_to` factor, as a sweep of those would) stays
/// without one.
#[sqlx::test(migrations = "../../migrations")]
async fn unmark_leaves_the_canonicals_other_factors_as_it_found_them(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let atom = fixture::seed_public_claim(&pool, a, "atom").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let supporter = fixture::seed_public_claim(&pool, a, "supporter").await;
    let e_dec = edge(&pool, canonical, atom, "decomposes_to").await;
    sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = $1::text")
        .bind(e_dec)
        .execute(&pool)
        .await
        .expect("remove the decomposition's factor");
    let e_sup = edge(&pool, supporter, dup, "supports").await;

    let repair = mark(&pool, dup, canonical).await;
    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(
        factors_of_edge(&pool, e_sup).await,
        vec![sorted_pair(supporter, dup)],
        "calibration: the un-mark re-minted the duplicate's factor"
    );
    assert!(
        factors_of_edge(&pool, e_dec).await.is_empty(),
        "the un-mark mints nothing for a canonical edge it did not move"
    );
}

/// The mark side of the factor graph (backlog ddb231b7). Retiring the
/// duplicate deletes every factor naming it, and the repair re-points its
/// edges onto the canonical by UPDATE, which `edges_auto_factor` (INSERT only)
/// never sees. So each edge the canonical inherits must get the factor the
/// trigger would mint for it as it now stands: the row it had, with the
/// duplicate replaced by the canonical in its variables, its `source_var` and
/// its edge endpoints, and visible to BP's own read of the canonical
/// (`FactorRepository::get_for_claim`). The re-mint is confined to the edges
/// the mark moved: a canonical edge whose factor something else removed (a
/// `decomposes_to` factor, as a sweep of those would) stays without one, and a
/// moved edge whose `(type, pair)` slot the canonical already holds leaves
/// that slot's one factor as it was. A redundant copy the mark retracted gets
/// none. A moved `decomposes_to` edge gets NO factor (migration 262: the
/// trigger mints none, and the re-mint is the trigger's body over a set), even
/// when the duplicate held one minted before 262: the mark must not put a
/// decomposition back into the factor graph.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_gives_the_canonical_a_factor_for_every_edge_it_inherits(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let supporter = fixture::seed_public_claim(&pool, a, "supporter").await;
    let supported = fixture::seed_public_claim(&pool, a, "supported").await;
    let rival = fixture::seed_public_claim(&pool, a, "rival").await;
    let twin = fixture::seed_public_claim(&pool, a, "twin").await;
    let holder = fixture::seed_public_claim(&pool, a, "slot holder").await;
    let atom = fixture::seed_public_claim(&pool, a, "atom").await;
    let dup_atom = fixture::seed_public_claim(&pool, a, "the duplicate's atom").await;

    let e_in = edge(&pool, supporter, dup, "supports").await;
    let e_out = edge(&pool, dup, supported, "supports").await;
    let e_con = edge(&pool, dup, rival, "contradicts").await;
    let e_twin_dup = edge(&pool, twin, dup, "supports").await;
    edge(&pool, twin, canonical, "supports").await;
    let e_held = edge(&pool, holder, canonical, "provides_evidence").await;
    let e_hold_dup = edge(&pool, holder, dup, "supports").await;
    let e_dec = edge(&pool, canonical, atom, "decomposes_to").await;
    let e_dup_dec = edge(&pool, dup, dup_atom, "decomposes_to").await;
    sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = $1::text")
        .bind(e_dec)
        .execute(&pool)
        .await
        .expect("remove the decomposition's factor");
    assert!(
        factor_rows(&pool, e_dup_dec).await.is_empty(),
        "calibration: the trigger mints no factor for a decomposes_to edge (262)"
    );
    // The duplicate's decomposition as a database migrated before 262 holds
    // it: the row 217's trigger minted, keyed to the edge.
    let mut dup_pair = [dup, dup_atom];
    dup_pair.sort();
    sqlx::query(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         VALUES ('directional_support', $1, $2, $3, $4)",
    )
    .bind(dup_pair.to_vec())
    .bind(serde_json::json!({
        "forward_strength": 0.0, "reverse_strength": 0.6, "source_var": dup.to_string()
    }))
    .bind(format!(
        "Auto-generated from decomposes_to edge {e_dup_dec}"
    ))
    .bind(serde_json::json!({
        "source_edge_id": e_dup_dec, "relationship": "decomposes_to",
        "edge_source_id": dup, "edge_target_id": dup_atom
    }))
    .execute(&pool)
    .await
    .expect("seed the pre-262 decomposition factor");

    let moved = [e_in, e_out, e_con];
    let mut before = Vec::new();
    for e in &moved {
        let rows = factor_rows(&pool, *e).await;
        assert_eq!(
            rows.len(),
            1,
            "calibration: the trigger minted edge {e}'s factor"
        );
        before.push(rows[0].clone());
    }
    let held_before = factor_rows(&pool, e_held).await;
    assert_eq!(held_before.len(), 1, "calibration: the canonical's slot");

    mark(&pool, dup, canonical).await;

    // Each inherited edge's factor, as the trigger would mint it now.
    let swap = |id: Uuid| if id == dup { canonical } else { id };
    let bp_view = epigraph_db::FactorRepository::get_for_claim(&pool, canonical)
        .await
        .expect("BP's read of the canonical");
    for (e, old) in moved.iter().zip(&before) {
        let (source, target): (Uuid, Uuid) =
            sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
                .bind(e)
                .fetch_one(&pool)
                .await
                .expect("edge");
        assert!(
            source == canonical || target == canonical,
            "calibration: the mark moved edge {e} onto the canonical"
        );
        let mut expected = old.clone();
        expected.1 = sorted_pair(swap(old.1[0]), swap(old.1[1]));
        if let Some(sv) = expected.2.get_mut("source_var") {
            *sv = serde_json::json!(source.to_string());
        }
        expected.4["edge_source_id"] = serde_json::json!(source);
        expected.4["edge_target_id"] = serde_json::json!(target);
        assert_eq!(
            factor_rows(&pool, *e).await,
            vec![expected.clone()],
            "the canonical inherits edge {e}'s factor, keyed to the edge and naming the canonical"
        );
        let in_bp_view = bp_view
            .iter()
            .any(|f| f.properties["source_edge_id"] == serde_json::json!(e.to_string()));
        assert!(
            in_bp_view,
            "BP's read of the canonical sees inherited edge {e}'s factor"
        );
    }
    let (dec_source, _): (Uuid, Uuid) =
        sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
            .bind(e_dup_dec)
            .fetch_one(&pool)
            .await
            .expect("edge");
    assert_eq!(
        dec_source, canonical,
        "calibration: the mark moved the duplicate's decomposition onto the canonical"
    );
    assert!(
        factor_rows(&pool, e_dup_dec).await.is_empty(),
        "the mark re-minted a factor for the inherited decomposition; a decomposes_to edge \
         gets none (262)"
    );
    assert!(
        factor_rows(&pool, e_twin_dup).await.is_empty(),
        "the retracted redundant copy gets no factor"
    );
    assert!(
        factor_rows(&pool, e_dec).await.is_empty(),
        "the mark mints nothing for a canonical edge it did not move"
    );
    assert!(
        factor_rows(&pool, e_hold_dup).await.is_empty(),
        "a moved edge whose slot the canonical already holds mints no second factor"
    );
    assert_eq!(
        factor_rows(&pool, e_held).await,
        held_before,
        "the canonical's own slot holder is left as it was"
    );
}

/// A matcher edge whose score was later changed to something the trigger's
/// cast would reject (properties can be patched after the INSERT the trigger
/// saw) does not make the un-mark fail: the re-mint falls back to the
/// constant strength, as the trigger does for a missing score.
#[sqlx::test(migrations = "../../migrations")]
async fn a_malformed_matcher_score_does_not_block_the_unmark(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let source = fixture::seed_public_claim(&pool, a, "matched source").await;
    let e = edge_with_props(
        &pool,
        source,
        dup,
        "CORROBORATES",
        serde_json::json!({"source": "cross_source_matcher", "score": 0.9}),
    )
    .await;
    sqlx::query(
        "UPDATE edges SET properties = jsonb_set(properties, '{score}', '\"high\"') WHERE id = $1",
    )
    .bind(e)
    .execute(&pool)
    .await
    .expect("patch the score");

    let repair = mark(&pool, dup, canonical).await;
    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(strength_of(&pool, e, "strength").await, Some(0.85));
}

/// A patched matcher score that is decimal-shaped but whose exponent
/// overflows `numeric` (e.g. "1e999999") must not abort the un-mark either:
/// the cast would raise "value overflows numeric format", so the shape guard
/// has to reject it and the re-mint falls back to the constant strength.
#[sqlx::test(migrations = "../../migrations")]
async fn an_overflowing_matcher_score_exponent_does_not_block_the_unmark(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let source = fixture::seed_public_claim(&pool, a, "matched source").await;
    let e = edge_with_props(
        &pool,
        source,
        dup,
        "CORROBORATES",
        serde_json::json!({"source": "cross_source_matcher", "score": 0.9}),
    )
    .await;
    sqlx::query(
        "UPDATE edges SET properties = jsonb_set(properties, '{score}', '\"1e999999\"') WHERE id = $1",
    )
    .bind(e)
    .execute(&pool)
    .await
    .expect("patch the score");

    let repair = mark(&pool, dup, canonical).await;
    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(strength_of(&pool, e, "strength").await, Some(0.85));
}

/// Backlog 5272d890 (1), the round-trip over-mint PR #687 left as a known
/// limitation. The canonical has an edge to X whose factor something removed;
/// the duplicate has an edge from X of a different relationship that maps to
/// the same `(factor_type, pair)` slot. The mark mints the moved edge's factor
/// into that empty slot; the un-mark deletes it again, and at origin/main the
/// freed slot was then re-filled from the canonical's own edge, so the round
/// trip left the canonical a factor it did not have before the mark. The
/// revert record now names the canonical's edges that sat unfactored in a slot
/// the mark minted into, and the un-mark leaves them as it found them.
///
/// The second arm is the refill the un-mark must keep: a canonical edge of the
/// same slot created AFTER the mark could not mint (the mark's factor held the
/// slot) and gets its factor once the un-mark frees it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mark_unmark_round_trip_leaves_an_unfactored_canonical_edge_unfactored(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;

    // Arm 1: the canonical's edge was unfactored before the mark.
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let x = fixture::seed_public_claim(&pool, a, "x").await;
    let e_c = edge(&pool, x, canonical, "provides_evidence").await;
    sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = $1::text")
        .bind(e_c)
        .execute(&pool)
        .await
        .expect("remove the canonical edge's factor");
    let e_d = edge(&pool, x, dup, "supports").await;
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(
        factors_of_edge(&pool, e_d).await,
        vec![sorted_pair(x, canonical)],
        "CALIBRATION: the mark minted the moved edge's factor into the empty slot"
    );
    // The revert payload records exactly that slot, read here from the factor
    // row the mark actually wrote, and the canonical edge it found unfactored.
    let minted = factor_rows(&pool, e_d).await;
    let [(factor_type, vars, ..)] = minted.as_slice() else {
        panic!("CALIBRATION: one factor for the moved edge: {minted:?}");
    };
    assert_eq!(
        repair.revert.minted_factor_slots,
        vec![format!("{factor_type}:{},{}", vars[0], vars[1])],
        "the record names the slot the mark minted"
    );
    assert_eq!(
        repair.revert.slot_edges_without_factor,
        vec![e_c],
        "the record names the canonical edge the mark found unfactored in that slot"
    );
    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(
        factors_of_edge(&pool, e_d).await,
        vec![sorted_pair(x, dup)],
        "CALIBRATION: the un-mark put the duplicate's factor back"
    );
    assert!(
        factors_of_edge(&pool, e_c).await.is_empty(),
        "the round trip must not mint a factor for the canonical edge the mark found unfactored"
    );

    // Arm 2: the canonical's edge came after the mark.
    let canonical2 = fixture::seed_public_claim(&pool, a, "canonical 2").await;
    let dup2 = fixture::seed_public_claim(&pool, a, "duplicate 2").await;
    let y = fixture::seed_public_claim(&pool, a, "y").await;
    let e_d2 = edge(&pool, y, dup2, "supports").await;
    let repair2 = mark(&pool, dup2, canonical2).await;
    let e_c2 = edge(&pool, y, canonical2, "provides_evidence").await;
    assert!(
        factors_of_edge(&pool, e_c2).await.is_empty(),
        "CALIBRATION: the mark's factor held the slot, so the later edge minted none"
    );
    unmark(&pool, dup2, &repair2.revert).await;
    assert_eq!(
        factors_of_edge(&pool, e_d2).await,
        vec![sorted_pair(y, dup2)]
    );
    assert_eq!(
        factors_of_edge(&pool, e_c2).await,
        vec![sorted_pair(y, canonical2)],
        "a canonical edge created after the mark gets the slot the un-mark frees"
    );
}

/// A revert record written before backlog 5272d890 (1) carries neither
/// `minted_factor_slots` nor `slot_edges_without_factor`. It still parses
/// (both default to empty), and its un-mark re-fills a freed slot from any
/// canonical edge, as every un-mark did before the fields existed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_record_from_before_the_minted_slots_unmarks_as_before(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let x = fixture::seed_public_claim(&pool, a, "x").await;
    let e_c = edge(&pool, x, canonical, "provides_evidence").await;
    sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = $1::text")
        .bind(e_c)
        .execute(&pool)
        .await
        .expect("remove the canonical edge's factor");
    let e_d = edge(&pool, x, dup, "supports").await;
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(
        repair.revert.slot_edges_without_factor,
        vec![e_c],
        "CALIBRATION: a record written now names the unfactored canonical edge"
    );

    let mut old = serde_json::to_value(&repair.revert).expect("serialize the record");
    let fields = old.as_object_mut().expect("the record is an object");
    assert!(
        fields.remove("minted_factor_slots").is_some()
            && fields.remove("slot_edges_without_factor").is_some(),
        "CALIBRATION: both fields were serialized"
    );
    let old: epigraph_db::DedupRevert =
        serde_json::from_value(old).expect("a record without the fields still parses");
    assert!(old.minted_factor_slots.is_empty() && old.slot_edges_without_factor.is_empty());

    unmark(&pool, dup, &old).await;
    assert_eq!(
        factors_of_edge(&pool, e_d).await,
        vec![sorted_pair(x, dup)],
        "CALIBRATION: the un-mark put the duplicate's factor back"
    );
    assert_eq!(
        factors_of_edge(&pool, e_c).await,
        vec![sorted_pair(x, canonical)],
        "with no record of the unfactored edge, the freed slot is re-filled from it, as before"
    );
}

/// `supporter -> dup`, declared private to `owner` (and `co`).
async fn declared_edge(
    pool: &PgPool,
    supporter: Uuid,
    dup: Uuid,
    owner: Uuid,
    co: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', 'group', $3, $4) RETURNING id",
    )
    .bind(supporter)
    .bind(dup)
    .bind(owner)
    .bind(co)
    .fetch_one(pool)
    .await
    .expect("declare an edge")
}

/// An edge's tuple, then its declaration, each `(owner, co-owner)`.
async fn groups_of(pool: &PgPool, edge: Uuid) -> [(Uuid, Option<Uuid>); 2] {
    let (o, c, d, dc): (Uuid, Option<Uuid>, Uuid, Option<Uuid>) = sqlx::query_as(
        "SELECT owner_group_id, co_owner_group_id, \
                declared_owner_group_id, declared_co_owner_group_id \
           FROM edges WHERE id = $1 AND visibility = 'group'",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("a declared edge");
    [(o, c), (d, dc)]
}

/// An un-mark restores a declared edge's DECLARATION; the tuple follows from it
/// and the endpoints as they are now. The group of an endpoint that has left it
/// since the mark is not put back; a recorded declared group is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_goes_back_by_its_declaration(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let (kk, k) = fixture::seed_agent_with_group(&pool, "group-k").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let private = fixture::seed_group_claim(&pool, kk, k, "K's supporter").await;
    let open = fixture::seed_public_claim(&pool, a, "public supporter").await;
    let left = declared_edge(&pool, private, dup, h, None).await;
    let narrowed = declared_edge(&pool, open, dup, h, Some(k)).await;
    let [(o, co), declared] = groups_of(&pool, left).await;
    assert!([(h, Some(k)), (k, Some(h))].contains(&(o, co)));
    assert_eq!(declared, (h, None));

    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(repair.retargeted_edges.len(), 2, "calibration");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query("UPDATE claims SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(private)
        .bind(Uuid::nil())
        .execute(&mut *tx)
        .await
        .expect("the supporter leaves K");
    sqlx::query(
        "UPDATE edges SET co_owner_group_id = NULL, declared_co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(narrowed)
    .execute(&mut *tx)
    .await
    .expect("one declaration loses K");
    tx.commit().await.expect("commit");

    unmark(&pool, dup, &repair.revert).await;
    assert_eq!(groups_of(&pool, left).await, [(h, None), (h, None)]);
    assert_eq!(
        groups_of(&pool, narrowed).await,
        [(h, Some(k)), (h, Some(k))]
    );
    for e in [left, narrowed] {
        let target: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
            .bind(e)
            .fetch_one(&pool)
            .await
            .expect("target");
        assert_eq!(target, dup);
    }
}

/// A record whose tuple names a group nothing explains (one written before the
/// record kept a declaration) refuses the un-mark and names the edge: the edge
/// is never widened silently. Recording the group on the edge lets it through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_group_of_unknown_origin_refuses_the_unmark(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "group-k").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let open = fixture::seed_public_claim(&pool, a, "public supporter").await;
    let e = declared_edge(&pool, open, dup, h, None).await;
    let mut record = mark(&pool, dup, canonical).await.revert;
    // The record as it was before it kept the declaration, of an edge narrowed
    // to K: such a record is a JSON object without the three keys.
    let mut old = serde_json::to_value(&record.edge_tenancy).expect("json");
    for t in old.as_array_mut().expect("an array") {
        let t = t.as_object_mut().expect("an object");
        for key in [
            "declared_owner_group_id",
            "declared_co_owner_group_id",
            "endpoint_group_ids",
        ] {
            assert!(t.remove(key).is_some(), "calibration: the record has {key}");
        }
        t.insert("co_owner_group_id".into(), serde_json::json!(k));
    }
    record.edge_tenancy = serde_json::from_value(old).expect("an old record still parses");
    let before = snapshot(&pool, &[dup, canonical, open]).await;

    let viewer = bypass_viewer(&pool).await;
    let mut tx = pool.begin().await.expect("begin");
    let err = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut tx,
        &viewer,
        ClaimId::from_uuid(dup),
        &record,
    )
    .await
    .expect_err("the un-mark must be refused");
    tx.rollback().await.expect("rollback");
    let text = err.to_string();
    assert!(
        text.contains(epigraph_db::UNSETTLED_EDGE_REFUSAL)
            && text.contains(&e.to_string())
            && text.contains("declared_co_owner_group_id"),
        "{text}"
    );
    assert_eq!(snapshot(&pool, &[dup, canonical, open]).await, before);

    sqlx::query(
        "UPDATE edges SET co_owner_group_id = $2, declared_co_owner_group_id = $2 WHERE id = $1",
    )
    .bind(e)
    .bind(k)
    .execute(&pool)
    .await
    .expect("record the group");
    unmark(&pool, dup, &record).await;
    assert_eq!(groups_of(&pool, e).await, [(h, Some(k)), (h, Some(k))]);
}

/// Un-mark `dup` in a transaction that is rolled back; the refusal's text.
async fn unmark_refusal(pool: &PgPool, dup: Uuid, record: &epigraph_db::DedupRevert) -> String {
    let viewer = bypass_viewer(pool).await;
    let mut tx = pool.begin().await.expect("begin");
    let err = ClaimRepository::unmark_duplicate_with_reversal_conn(
        &mut tx,
        &viewer,
        ClaimId::from_uuid(dup),
        record,
    )
    .await
    .expect_err("the un-mark must be refused");
    tx.rollback().await.expect("rollback");
    err.to_string()
}

/// The write that settles a declared edge is bound by the viewer it is given:
/// one whose groups may not write the edge gets an error naming it, as does an
/// edge that is gone. "Nothing to do" is a different answer from "matched no
/// row".
#[sqlx::test(migrations = "../../migrations")]
async fn settling_a_declared_edge_is_bound_by_the_viewer(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (hh, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let (kk, k) = fixture::seed_agent_with_group(&pool, "group-k").await;
    let c = fixture::seed_public_claim(&pool, a, "a claim").await;
    let open = fixture::seed_public_claim(&pool, a, "public supporter").await;
    let e = declared_edge(&pool, open, c, h, None).await;
    let bypass = bypass_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let conn: &mut PgConnection = &mut conn;
    let read = epigraph_db::DeclaredEdge::fetch(conn, &[e])
        .await
        .expect("read");
    let edge = &read[0];
    let theirs = Viewer::resolve(&pool, kk).await.expect("K's viewer");
    let own = Viewer::resolve(&pool, hh).await.expect("H's viewer");

    for v in [&*bypass, &own, &theirs] {
        assert!(!edge.settle(conn, v, &[h]).await.expect("already stands"));
    }
    // The connection is the harness superuser's: only the viewer can refuse.
    let err = edge
        .settle(conn, &theirs, &[h, k])
        .await
        .expect_err("not K's edge to write");
    assert!(
        matches!(err, epigraph_db::DbError::InvalidData { .. })
            && err.to_string().contains(&e.to_string()),
        "{err}"
    );
    assert_eq!(groups_of(&pool, e).await, [(h, None), (h, None)]);

    assert!(edge.settle(conn, &own, &[h, k]).await.expect("H's own"));
    assert_eq!(groups_of(&pool, e).await, [(h, Some(k)), (h, Some(k))]);
    let read = epigraph_db::DeclaredEdge::fetch(conn, &[e])
        .await
        .expect("read again");
    assert!(read[0].settle(conn, &bypass, &[h]).await.expect("bypass"));
    assert_eq!(groups_of(&pool, e).await, [(h, None), (h, None)]);

    sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(e)
        .execute(&mut *conn)
        .await
        .expect("delete the edge");
    let err = edge
        .settle(conn, &bypass, &[h, k])
        .await
        .expect_err("the edge is gone");
    assert!(err.to_string().contains(&e.to_string()), "{err}");
}

/// An un-mark whose settling write matches no row fails and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unmark_that_cannot_settle_a_declared_edge_fails(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "group-k").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let open = fixture::seed_public_claim(&pool, a, "public supporter").await;
    let e = declared_edge(&pool, open, dup, h, Some(k)).await;
    let record = mark(&pool, dup, canonical).await.revert;
    sqlx::query(
        "UPDATE edges SET co_owner_group_id = NULL, declared_co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .execute(&pool)
    .await
    .expect("the declaration loses K");
    let before = snapshot(&pool, &[dup, canonical, open]).await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.test_skip_settling() RETURNS trigger LANGUAGE plpgsql \
           AS 'BEGIN RETURN NULL; END'; \
         CREATE TRIGGER aaa_test_skip_settling \
           BEFORE UPDATE OF declared_owner_group_id ON public.edges \
           FOR EACH ROW EXECUTE FUNCTION public.test_skip_settling()",
    )
    .execute(&pool)
    .await
    .expect("the settling write matches no row");
    let text = unmark_refusal(&pool, dup, &record).await;
    assert!(
        text.contains(&format!("declared edge {e} was not settled")),
        "{text}"
    );
    assert_eq!(snapshot(&pool, &[dup, canonical, open]).await, before);

    sqlx::raw_sql(
        "DROP TRIGGER aaa_test_skip_settling ON public.edges; \
         DROP FUNCTION public.test_skip_settling()",
    )
    .execute(&pool)
    .await
    .expect("drop the trigger");
    unmark(&pool, dup, &record).await;
    assert_eq!(groups_of(&pool, e).await, [(h, Some(k)), (h, Some(k))]);
}

/// The groups the MOVE gave a declared edge (the private canonical's) are no
/// narrowing: the un-mark drops them and is not refused. A group written to the
/// tuple alone since the mark is one, and refuses it by name.
#[sqlx::test(migrations = "../../migrations")]
async fn the_canonicals_group_is_explained_and_an_unrecorded_narrowing_is_not(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "group-k").await;
    let open = fixture::seed_public_claim(&pool, a, "public supporter").await;
    for (private_canonical, narrowed) in [(true, false), (false, true), (false, false)] {
        let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
        let canonical = if private_canonical {
            fixture::seed_group_claim(&pool, a, g, "private canonical").await
        } else {
            fixture::seed_public_claim(&pool, a, "public canonical").await
        };
        let e = declared_edge(&pool, open, dup, h, None).await;
        let repair = mark(&pool, dup, canonical).await;
        let [(o, co), _] = groups_of(&pool, e).await;
        assert_eq!(
            [o, co.unwrap_or(o)].contains(&g),
            private_canonical,
            "calibration: the move gave the edge the canonical's group"
        );
        if narrowed {
            let guard = "TRIGGER edges_tenancy_declared_guard";
            for (state, sql) in [
                (
                    "DISABLE",
                    "UPDATE edges SET co_owner_group_id = $2 WHERE id = $1",
                ),
                ("ENABLE", "SELECT $1::uuid, $2::uuid"),
            ] {
                sqlx::raw_sql(&format!("ALTER TABLE edges {state} {guard}"))
                    .execute(&pool)
                    .await
                    .expect("the guard");
                sqlx::query(sql)
                    .bind(e)
                    .bind(k)
                    .execute(&pool)
                    .await
                    .expect("narrow by the tuple alone");
            }
            let claims = [dup, canonical, open];
            let before = snapshot(&pool, &claims).await;
            let text = unmark_refusal(&pool, dup, &repair.revert).await;
            assert!(
                text.contains(epigraph_db::UNSETTLED_EDGE_REFUSAL) && text.contains(&e.to_string()),
                "{text}"
            );
            assert_eq!(snapshot(&pool, &claims).await, before);
            assert_eq!(groups_of(&pool, e).await, [(h, Some(k)), (h, None)]);
            continue;
        }
        unmark(&pool, dup, &repair.revert).await;
        assert_eq!(groups_of(&pool, e).await, [(h, None), (h, None)]);
    }
}

/// A record written before it kept an origin, of an edge that still carries the
/// private duplicate's group after its move (before 470 a re-point between
/// public ends left it): the duplicate explains the group once it is an
/// endpoint again, so the un-mark is not refused.
#[sqlx::test(migrations = "../../migrations")]
async fn the_duplicates_own_group_is_explained_by_an_older_record(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let dup = fixture::seed_group_claim(&pool, a, g, "private duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let open = fixture::seed_public_claim(&pool, a, "public supporter").await;
    let e = declared_edge(&pool, open, dup, h, None).await;
    let was = groups_of(&pool, e).await;
    let mut record = mark(&pool, dup, canonical).await.revert;
    assert_eq!(groups_of(&pool, e).await, [(h, None), (h, None)]);
    let t = record
        .edge_tenancy
        .iter_mut()
        .find(|t| t.id == e)
        .expect("the record keeps the edge's tenancy");
    t.declared_owner_group_id = None;
    t.endpoint_group_ids = None;
    for sql in [
        "ALTER TABLE edges DISABLE TRIGGER edges_tenancy_declared_guard",
        &format!("UPDATE edges SET co_owner_group_id = '{g}' WHERE id = '{e}'"),
        "ALTER TABLE edges ENABLE TRIGGER edges_tenancy_declared_guard",
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.expect(sql);
    }

    unmark(&pool, dup, &record).await;
    let back = groups_of(&pool, e).await;
    let set = |(o, c): (Uuid, Option<Uuid>)| std::collections::BTreeSet::from([Some(o), c]);
    assert_eq!((set(back[0]), back[1]), (set(was[0]), was[1]));
}

/// A declared edge from the duplicate to a frame goes back by its declaration
/// like one to a claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_to_a_frame_goes_back_by_its_declaration(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "writer").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "group-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "group-k").await;
    let dup = fixture::seed_public_claim(&pool, a, "duplicate").await;
    let canonical = fixture::seed_public_claim(&pool, a, "canonical").await;
    let frame = FrameRepository::create(
        &pool,
        "unmark-declared-frame",
        None,
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("frame")
    .id;
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'claim', $2, 'frame', 'relates_to', 'group', $3, $4) RETURNING id",
    )
    .bind(dup)
    .bind(frame)
    .bind(h)
    .bind(k)
    .fetch_one(&pool)
    .await
    .expect("declare an edge to a frame");
    let repair = mark(&pool, dup, canonical).await;
    assert_eq!(repair.revert.resourced_edges, vec![e], "calibration");
    sqlx::query(
        "UPDATE edges SET co_owner_group_id = NULL, declared_co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .execute(&pool)
    .await
    .expect("the declaration loses K");

    unmark(&pool, dup, &repair.revert).await;
    let source: Uuid = sqlx::query_scalar("SELECT source_id FROM edges WHERE id = $1")
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("source");
    assert_eq!(source, dup);
    assert_eq!(groups_of(&pool, e).await, [(h, Some(k)), (h, Some(k))]);
}
