//! `supersede_claim` names every claim that depended on the retired one
//! (backlog 80ab341f).
//!
//! The cascade's `belief_cascade.targets` names only the dependents it found
//! a derived record (a BBA or a cache) to repair on, and on the DEFERRED path
//! (no maintenance connection) the report is empty, so before this the caller
//! was told nothing about a claim it had just knocked a supporter out from
//! under. The response now carries `dependents`, read before the act through
//! the caller's viewer, on both paths:
//!
//! - deferred: a `supports` dependent with NO BBA from the retired claim is
//!   named, a `corroborates` stored in the reverse direction is named, an
//!   `elaborates` neighbour is not, a dependent the caller cannot read is
//!   omitted even though the caller can read the edge to it, and a dependent
//!   the caller CAN read is omitted when the edge to it is one it cannot;
//! - applied: a dependent with no BBA is named in `dependents` while
//!   `belief_cascade.targets` names only the BBA-backed one.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{
    build_scoped_test_server, first_text, insert_claim_edge, personal_group_of,
    seed_claim_with_belief,
};
use epigraph_mcp::tools::link_epistemic::do_link_epistemic;
use epigraph_mcp::tools::supersede::supersede_claim;
use epigraph_mcp::types::{LinkEpistemicParams, SupersedeClaimParams};
use sqlx::PgPool;
use uuid::Uuid;

/// The `(claim_id, relationship)` pairs of a response's `dependents`, sorted.
fn named(json: &serde_json::Value) -> Vec<(Uuid, String)> {
    let mut out: Vec<(Uuid, String)> = json["dependents"]
        .as_array()
        .unwrap_or_else(|| panic!("`dependents` must be an array; got {json}"))
        .iter()
        .map(|d| {
            (
                d["claim_id"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| panic!("dependent claim_id: {d}")),
                d["relationship"]
                    .as_str()
                    .unwrap_or_else(|| panic!("dependent relationship: {d}"))
                    .to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

async fn bba_count(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count BBAs")
}

/// The deferred path (no maintenance connection): the server's own agent on
/// stdio supersedes its own claim A.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deferred_supersede_names_every_readable_dependent(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let agent = server.server_agent_id().await.expect("server agent");
    let group = personal_group_of(&pool, agent).await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, agent)
        .await
        .expect("resolve");

    let a = fixture::seed_group_claim(&pool, agent, group, "the claim to restate").await;
    // B: A supports B, wired raw, so B holds no BBA from A (none at all).
    let b = fixture::seed_public_claim(&pool, agent, "a supported claim with no BBA").await;
    insert_claim_edge(&pool, a, b, "supports").await;
    // C: C corroborates A, stored in the REVERSE direction (symmetric).
    let c = fixture::seed_public_claim(&pool, agent, "a corroborating claim").await;
    insert_claim_edge(&pool, c, a, "corroborates").await;
    // D: an `elaborates` neighbour is not a dependent.
    let d = fixture::seed_public_claim(&pool, agent, "an elaboration").await;
    insert_claim_edge(&pool, a, d, "elaborates").await;
    // P: a stranger's group-private claim A supports. The EDGE is forced into
    // the caller's own group so the caller can read it: only the claim
    // predicate keeps P out.
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let p = fixture::seed_group_claim(&pool, stranger, stranger_group, "a private dependent").await;
    let a_to_p = fixture::seed_edge_owned_by(&pool, a, p, "group", group).await;
    // H: a PUBLIC claim A supports through an edge owned by the stranger's
    // group: only the edge predicate keeps H out.
    let h = fixture::seed_public_claim(&pool, agent, "a dependent behind a hidden edge").await;
    let a_to_h = fixture::seed_edge_owned_by(&pool, a, h, "group", stranger_group).await;

    // Preconditions, each of which would make an assertion below vacuous.
    assert_eq!(bba_count(&pool, b).await, 0, "B must hold no BBA");
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(
        epigraph_db::EdgeRepository::may_be_changed_by(&mut conn, &viewer, a_to_p)
            .await
            .expect("edge visibility"),
        "the A->P edge must be the caller's own, so that only P's tenancy hides it"
    );
    assert!(
        !epigraph_db::EdgeRepository::visible_to(&mut conn, &viewer, a_to_h)
            .await
            .expect("edge visibility"),
        "the caller must not be able to read the A->H edge"
    );
    drop(conn);
    let readable = epigraph_db::ClaimRepository::visible_claim_ids(&pool, &viewer, &[p, b, c, h])
        .await
        .expect("claim visibility");
    assert!(!readable.contains(&p), "the caller must not read P");
    assert!(readable.contains(&b) && readable.contains(&c) && readable.contains(&h));

    let r = supersede_claim(
        &server,
        &viewer,
        SupersedeClaimParams {
            claim_id: a.to_string(),
            content: "the restated claim".to_string(),
            truth_value: 0.6,
            reason: "dependents on the deferred path".to_string(),
            cause: None,
        },
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("the author supersedes its own claim: {e:?}"));
    let json = first_text(&r);

    assert_eq!(
        json["cascade"]["status"].as_str(),
        Some("deferred"),
        "fixture: this server has no maintenance connection; got {json}"
    );
    assert_eq!(
        json["belief_cascade"]["targets"].as_array().map(Vec::len),
        Some(0),
        "the deferred report names nothing; got {json}"
    );

    let mut want = vec![(b, "supports".to_string()), (c, "corroborates".to_string())];
    want.sort();
    assert_eq!(
        named(&json),
        want,
        "dependents must name B (no BBA) and C (reverse corroborates), and \
         neither D (elaborates), P (unreadable claim) nor H (unreadable edge); got {json}"
    );
    let b_row = json["dependents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["claim_id"].as_str() == Some(b.to_string().as_str()))
        .expect("B's row");
    assert!(
        b_row["truth_value"].as_f64().is_some(),
        "each dependent carries its belief state; got {b_row}"
    );
    assert_eq!(
        b_row["role"].as_str(),
        Some("standalone"),
        "each dependent carries its role; got {b_row}"
    );
    assert!(
        b_row["edge_id"].as_str().is_some(),
        "each dependent names its edge"
    );
}

/// The answer counts the links that contradict or refute the retired claim and
/// stay with it: those from a current claim, in force and accepted, that the
/// caller can read, and a `contradicts` stored the other way round.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersede_counts_the_contradictions_that_stay(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let agent = server.server_agent_id().await.expect("server agent");
    let group = personal_group_of(&pool, agent).await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, agent)
        .await
        .expect("resolve");
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "stranger").await;

    for against in [true, false] {
        let a =
            fixture::seed_group_claim(&pool, agent, group, &format!("restate me {against}")).await;
        let other = |tag: &'static str| {
            let pool = pool.clone();
            async move { fixture::seed_public_claim(&pool, agent, &format!("{tag} {against}")).await }
        };
        insert_claim_edge(&pool, other("a supporter").await, a, "supports").await;
        // Outgoing: A's own refutation is not made against A.
        insert_claim_edge(&pool, a, other("refuted by A").await, "refutes").await;
        if against {
            insert_claim_edge(&pool, other("one").await, a, "contradicts").await;
            insert_claim_edge(&pool, other("two").await, a, "refutes").await;
            insert_claim_edge(&pool, a, other("three").await, "contradicts").await;
        }
        // Not counted: retired, undecided, from a retired claim, unreadable
        // claim, unreadable link.
        let retired = other("four").await;
        insert_claim_edge(&pool, retired, a, "contradicts").await;
        let waiting = other("five").await;
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state) \
             VALUES ($1, 'claim', $2, 'claim', 'contradicts', 'candidate')",
        )
        .bind(waiting)
        .bind(a)
        .execute(&pool)
        .await
        .expect("a link nobody decided");
        let gone = other("six").await;
        insert_claim_edge(&pool, gone, a, "contradicts").await;
        for (sql, id) in [
            (
                "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE source_id = $1",
                retired,
            ),
            ("UPDATE claims SET is_current = false WHERE id = $1", gone),
        ] {
            sqlx::query(sql)
                .bind(id)
                .execute(&pool)
                .await
                .expect("take it out of the count");
        }
        let private =
            fixture::seed_group_claim(&pool, stranger, stranger_group, &format!("p {against}"))
                .await;
        fixture::seed_edge_owned_by(&pool, private, a, "group", group).await;
        let hidden = other("behind a hidden link").await;
        let hidden = fixture::seed_edge_owned_by(&pool, hidden, a, "group", stranger_group).await;
        sqlx::query(
            "UPDATE edges SET relationship = 'contradicts' WHERE id = $1 OR source_id = $2",
        )
        .bind(hidden)
        .bind(private)
        .execute(&pool)
        .await
        .expect("they contradict A");

        let r = supersede_claim(
            &server,
            &viewer,
            SupersedeClaimParams {
                claim_id: a.to_string(),
                content: format!("restated {against}"),
                truth_value: 0.6,
                reason: "count what stays".to_string(),
                cause: None,
            },
            None,
        )
        .await
        .expect("supersede_claim succeeds");
        let json = first_text(&r);
        assert_eq!(
            json["contradictions_left"].as_i64(),
            Some(if against { 3 } else { 0 }),
            "{json}"
        );
    }
}

/// The applied path: the cascade runs, and `belief_cascade.targets` names only
/// the BBA-backed dependent. `dependents` names the other one too.
#[sqlx::test(migrations = "../../migrations")]
async fn an_applied_supersede_names_the_dependents_the_cascade_does_not(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(
        pool.clone(),
        fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(pool.clone()),
    );

    let a = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let wired = common::seed_claim(&pool, "a BBA-backed dependent", 0.5).await;
    let bare = common::seed_claim(&pool, "a dependent with no BBA", 0.5).await;
    let r = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: a.to_string(),
            target_claim_id: wired.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("link_epistemic supports");
    assert_eq!(
        first_text(&r)["belief_wired"],
        serde_json::Value::Bool(true),
        "fixture: A -> wired must carry a BBA"
    );
    insert_claim_edge(&pool, a, bare, "supports").await;
    assert_eq!(
        bba_count(&pool, bare).await,
        0,
        "fixture: bare holds no BBA"
    );

    let (auth, admin_viewer) = common::granted_server_admin(&server, &pool).await;
    let r = supersede_claim(
        &server,
        &admin_viewer,
        SupersedeClaimParams {
            claim_id: a.to_string(),
            content: format!("replacement for {a}"),
            truth_value: 0.5,
            reason: "dependents on the applied path".to_string(),
            cause: None,
        },
        Some(&auth),
    )
    .await
    .expect("supersede_claim succeeds");
    let json = first_text(&r);

    assert_eq!(
        json["cascade"]["status"].as_str(),
        Some("applied"),
        "{json}"
    );
    let targets: Vec<&str> = json["belief_cascade"]["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(
        targets,
        vec![wired.to_string().as_str()],
        "the cascade names only the BBA-backed dependent; got {json}"
    );
    let mut want = vec![
        (wired, "supports".to_string()),
        (bare, "supports".to_string()),
    ];
    want.sort();
    assert_eq!(named(&json), want, "{json}");
}
