//! Migration 423 (backlog 16f30831, native-research-structure K9, part 1):
//! the external-identity crosswalk on claims, edges and papers.
//!
//! What is pinned:
//!
//! * the trigger keeps `external_identifiers` equal to `properties.external`
//!   (insert, rewrite, removal, delete) for all three kinds, and a malformed
//!   declaration is refused 22023;
//! * one CURRENT record per (owner group, scheme, id): a second one is refused
//!   23505 without naming the holder; another owner group may hold the same
//!   identity; a retired claim or retracted edge frees it and keeps its row as
//!   lineage;
//! * nothing leaks: `ExternalIdentityRepository::resolve` and
//!   `IdPrefixRepository::matches` answer a hidden record exactly like an
//!   absent one, on the superuser pool (where only the spliced predicate
//!   decides) and on the application role (where 423's row policy decides);
//!   the application role cannot write the crosswalk;
//! * the import semantics: a re-import of the same content is a no-op, a
//!   changed content supersedes with lineage and the successor carries every
//!   identity of the retired record, a new identity inserts.
//! * `docs/runbooks/423-undo.sql` removes the crosswalk, keeps every
//!   declaration and is idempotent.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{AgentId, Claim, TenancyDecl, TruthValue};
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    id_prefix_bounds, ClaimImport, ClaimRepository, DbError, ExternalIdentityRepository,
    ExternalImport, ExternalRef, IdPrefixKind, IdPrefixRepository, ScopedPool, SessionGucMode,
    SupersedeActor, SupersedeTool,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

/// Set `properties.external` on a row of `table` (superuser pool).
async fn declare(pool: &PgPool, table: &str, id: Uuid, ext: Value) -> Result<(), sqlx::Error> {
    sqlx::query(&format!(
        "UPDATE {table} SET properties = jsonb_set(COALESCE(properties, '{{}}'::jsonb), \
         '{{external}}', $2) WHERE id = $1"
    ))
    .bind(id)
    .bind(ext)
    .execute(pool)
    .await
    .map(|_| ())
}

/// `(kind, scheme, external_id, version, record_group_id, is_current)` rows of
/// one record, in key order.
async fn rows_of(
    pool: &PgPool,
    id: Uuid,
) -> Vec<(String, String, String, Option<String>, Uuid, bool)> {
    sqlx::query_as(
        "SELECT record_kind, scheme, external_id, version, record_group_id, is_current \
         FROM external_identifiers WHERE record_id = $1 ORDER BY scheme, external_id",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("crosswalk rows")
}

async fn seed_paper(pool: &PgPool, doi: &str, visibility: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A paper', $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(visibility)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed paper")
}

fn ext(scheme: &str, id: &str) -> ExternalRef {
    ExternalRef::new(scheme, id, None).expect("valid identity")
}

async fn resolve_ids(
    pool: &PgPool,
    viewer: &Viewer,
    scheme: &str,
    id: &str,
) -> Vec<(String, Uuid, bool)> {
    let mut conn = pool.acquire().await.expect("conn");
    ExternalIdentityRepository::resolve(&mut *conn, viewer, &ext(scheme, id), 50)
        .await
        .expect("resolve")
        .into_iter()
        .map(|m| (m.kind, m.id, m.is_current))
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_crosswalk_follows_properties_external_for_every_kind(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9sync").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "a claim with a DOI").await;

    declare(
        &pool,
        "claims",
        claim,
        json!([{"scheme": " DOI ", "id": " 10.1000/A1 ", "version": "2"},
               {"scheme": "orcid", "id": "0000-0001"},
               {"scheme": "orcid", "id": "0000-0001"}]),
    )
    .await
    .expect("declare");
    assert_eq!(
        rows_of(&pool, claim).await,
        vec![
            (
                "claim".into(),
                "doi".into(),
                "10.1000/a1".into(),
                Some("2".into()),
                group,
                true
            ),
            (
                "claim".into(),
                "orcid".into(),
                "0000-0001".into(),
                None,
                group,
                true
            ),
        ],
        "the scheme and a DOI are lower-cased (493), the id and version trimmed, a repeated \
         entry kept once"
    );

    // A rewrite replaces the record's rows; removing the key removes them.
    declare(
        &pool,
        "claims",
        claim,
        json!([{"scheme": "doi", "id": "10.1000/b2"}]),
    )
    .await
    .expect("rewrite");
    assert_eq!(rows_of(&pool, claim).await.len(), 1);
    sqlx::query("UPDATE claims SET properties = properties - 'external' WHERE id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("remove");
    assert!(rows_of(&pool, claim).await.is_empty());

    // An edge: current while unretracted, lineage once retracted.
    let other = fixture::seed_group_claim(&pool, agent, group, "the edge's target").await;
    let edge = fixture::seed_edge(&pool, claim, other).await;
    declare(
        &pool,
        "edges",
        edge,
        json!([{"scheme": "nanopub", "id": "RA1"}]),
    )
    .await
    .expect("declare edge");
    assert!(rows_of(&pool, edge).await[0].5, "a live edge is current");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await
        .expect("retract");
    assert!(
        !rows_of(&pool, edge).await[0].5,
        "a retracted edge keeps its row, no longer current"
    );

    // A paper declared at insert, and its row gone with it.
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, visibility, owner_group_id, properties) \
         VALUES ('10.5555/k9', 'group', $1, $2) RETURNING id",
    )
    .bind(group)
    .bind(json!({"external": [{"scheme": "doi", "id": "10.5555/k9"}]}))
    .fetch_one(&pool)
    .await
    .expect("paper");
    assert_eq!(rows_of(&pool, paper).await[0].0, "paper");
    sqlx::query("DELETE FROM papers WHERE id = $1")
        .bind(paper)
        .execute(&pool)
        .await
        .expect("delete paper");
    assert!(rows_of(&pool, paper).await.is_empty());
}

/// A re-point (`UPDATE edges SET source_id, target_id`, as the dedup and
/// paper-merge paths do) lets `edges_tenancy` re-stamp the edge's owner group
/// without the statement naming `owner_group_id`; the crosswalk row must
/// follow it, or the old group keeps a stale hold on the identity.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_pointed_edge_moves_its_identity_to_its_new_owner_group(pool: PgPool) {
    let (agent, g) = fixture::seed_agent_with_group(&pool, "k9repoint").await;
    let (other, h) = fixture::seed_agent_with_group(&pool, "k9repoint2").await;
    let g1 = fixture::seed_group_claim(&pool, agent, g, "G source").await;
    let g2 = fixture::seed_group_claim(&pool, agent, g, "G target").await;
    let h1 = fixture::seed_group_claim(&pool, other, h, "H source").await;
    let h2 = fixture::seed_group_claim(&pool, other, h, "H target").await;
    let edge = fixture::seed_edge(&pool, g1, g2).await;
    let id = json!([{"scheme": "nanopub", "id": "RA-repoint"}]);
    declare(&pool, "edges", edge, id.clone())
        .await
        .expect("declare edge");
    assert_eq!(rows_of(&pool, edge).await[0].4, g, "stamped in G");

    sqlx::query("UPDATE edges SET source_id = $2, target_id = $3 WHERE id = $1")
        .bind(edge)
        .bind(h1)
        .bind(h2)
        .execute(&pool)
        .await
        .expect("re-point");
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("owner");
    assert_eq!(owner, h, "edges_tenancy re-stamped the edge into H");
    assert_eq!(
        rows_of(&pool, edge).await[0].4,
        h,
        "the crosswalk row follows the edge into H"
    );
    // G no longer holds the identity, so a G record may take it.
    declare(&pool, "claims", g1, id)
        .await
        .expect("G is free to declare the identity once the edge left it");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_malformed_declaration_is_refused(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9bad").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "malformed").await;
    for bad in [
        json!({"scheme": "doi", "id": "x"}),
        json!(["doi:x"]),
        json!([{"scheme": "doi"}]),
        json!([{"scheme": "doi", "id": 7}]),
        json!([{"scheme": "1doi", "id": "x"}]),
        json!([{"scheme": "doi", "id": "  "}]),
        json!([{"scheme": "doi", "id": "x", "version": 2}]),
    ] {
        let r = declare(&pool, "claims", claim, bad.clone()).await;
        assert_eq!(
            r.as_ref().err().and_then(sqlstate).as_deref(),
            Some("22023"),
            "{bad} must be refused 22023, got {r:?}"
        );
    }
    assert!(rows_of(&pool, claim).await.is_empty());
}

#[sqlx::test(migrations = "../../migrations")]
async fn one_current_record_per_owner_group_holds_an_identity(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9uniq").await;
    let (other_agent, other_group) = fixture::seed_agent_with_group(&pool, "k9uniq2").await;
    let first = fixture::seed_group_claim(&pool, agent, group, "first holder").await;
    let second = fixture::seed_group_claim(&pool, agent, group, "second holder").await;
    let elsewhere = fixture::seed_group_claim(&pool, other_agent, other_group, "other group").await;
    let paper = seed_paper(&pool, "10.5555/uniq", "group", group).await;
    let id = json!([{"scheme": "doi", "id": "10.5555/uniq"}]);

    declare(&pool, "claims", first, id.clone())
        .await
        .expect("first");
    let dup = declare(&pool, "claims", second, id.clone()).await;
    assert_eq!(
        dup.as_ref().err().and_then(sqlstate).as_deref(),
        Some("23505")
    );
    let text = dup.expect_err("refused").to_string();
    assert!(text.contains("doi:10.5555/uniq"), "{text}");
    assert!(
        !text.contains(&first.to_string()),
        "the refusal must not name the record that holds the identity: {text}"
    );
    // Of any kind: a paper of the same owner group cannot take it either.
    let dup_paper = declare(&pool, "papers", paper, id.clone()).await;
    assert_eq!(
        dup_paper.as_ref().err().and_then(sqlstate).as_deref(),
        Some("23505")
    );

    // Another owner group holds the same identity independently.
    declare(&pool, "claims", elsewhere, id.clone())
        .await
        .expect("other group");

    // Retiring the holder frees the identity and keeps its row as lineage.
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
         WHERE id = $1",
    )
    .bind(first)
    .execute(&pool)
    .await
    .expect("retire");
    assert!(!rows_of(&pool, first).await[0].5, "retired: not current");
    declare(&pool, "claims", second, id)
        .await
        .expect("the identity is free again");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_hidden_record_resolves_exactly_like_an_unknown_one(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "k9leak").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "k9leak-stranger").await;
    let world = fixture::world_group(&pool).await;
    let claim = fixture::seed_group_claim(&pool, member, group, "a private claim").await;
    let public = fixture::seed_public_claim(&pool, member, "a public claim").await;
    let edge = fixture::seed_edge_owned_by(&pool, claim, public, "group", group).await;
    let paper = seed_paper(&pool, "10.5555/leak", "group", group).await;
    let public_paper = seed_paper(&pool, "10.5555/leak", "public", world).await;
    declare(
        &pool,
        "claims",
        claim,
        json!([{"scheme": "doi", "id": "hidden-claim"}]),
    )
    .await
    .unwrap();
    declare(
        &pool,
        "edges",
        edge,
        json!([{"scheme": "doi", "id": "hidden-edge"}]),
    )
    .await
    .unwrap();
    declare(
        &pool,
        "papers",
        paper,
        json!([{"scheme": "doi", "id": "hidden-paper"}]),
    )
    .await
    .unwrap();
    declare(
        &pool,
        "papers",
        public_paper,
        json!([{"scheme": "doi", "id": "open-paper"}]),
    )
    .await
    .unwrap();

    let member_v = Viewer::resolve(&pool, member).await.expect("member");
    let stranger_v = Viewer::resolve(&pool, stranger).await.expect("stranger");

    // The superuser pool has no row security here: only the spliced
    // predicate stands between the stranger and the hidden records.
    for (id, kind, record) in [
        ("hidden-claim", "claim", claim),
        ("hidden-edge", "edge", edge),
        ("hidden-paper", "paper", paper),
    ] {
        assert_eq!(
            resolve_ids(&pool, &member_v, "doi", id).await,
            vec![(kind.to_string(), record, true)],
            "the member reads its own {kind}"
        );
        assert_eq!(
            resolve_ids(&pool, &stranger_v, "doi", id).await,
            resolve_ids(&pool, &stranger_v, "doi", "nobody-declared-this").await,
            "a hidden {kind} must answer exactly like an unknown id"
        );
        assert!(resolve_ids(&pool, &stranger_v, "doi", id).await.is_empty());
    }
    assert_eq!(
        resolve_ids(&pool, &stranger_v, "doi", "open-paper").await,
        vec![("paper".to_string(), public_paper, true)],
        "a public record resolves for anyone"
    );

    // Prefix resolution, generalised: the same rule for each kind.
    let evidence = fixture::seed_evidence(&pool, claim, "document").await;
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'cool, then scan') RETURNING id",
    )
    .bind(claim)
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("run");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, owner_group_id, \
         visibility) VALUES ('statistical', 'a t-test', $1, $2, 'group') RETURNING id",
    )
    .bind(member)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("analysis");
    for (kind, record) in [
        (IdPrefixKind::Claim, claim),
        (IdPrefixKind::Edge, edge),
        (IdPrefixKind::Paper, paper),
        (IdPrefixKind::Evidence, evidence),
        (IdPrefixKind::Run, run),
        (IdPrefixKind::Analysis, analysis),
    ] {
        let (lo, hi) = id_prefix_bounds(&record.to_string()).expect("full id");
        let mut conn = pool.acquire().await.expect("conn");
        let seen = IdPrefixRepository::matches(&mut *conn, &member_v, kind, lo, hi, 5)
            .await
            .expect("member prefix");
        assert_eq!(seen.iter().map(|m| m.id).collect::<Vec<_>>(), vec![record]);
        let hidden = IdPrefixRepository::matches(&mut *conn, &stranger_v, kind, lo, hi, 5)
            .await
            .expect("stranger prefix");
        assert!(hidden.is_empty(), "a hidden {kind:?} is no prefix match");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn on_the_application_role_the_row_policy_hides_what_the_record_hides(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "k9app").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "k9app-stranger").await;
    let claim = fixture::seed_group_claim(&pool, member, group, "private, declared").await;
    declare(
        &pool,
        "claims",
        claim,
        json!([{"scheme": "doi", "id": "app-hidden"}]),
    )
    .await
    .unwrap();
    // An edge and a paper private to the group, so each arm of the policy's
    // CASE is exercised, not only the claim arm.
    let target =
        fixture::seed_group_claim(&pool, member, group, "private, the edge's target").await;
    let edge = fixture::seed_edge(&pool, claim, target).await;
    declare(
        &pool,
        "edges",
        edge,
        json!([{"scheme": "doi", "id": "app-hidden-edge"}]),
    )
    .await
    .unwrap();
    let paper = seed_paper(&pool, "10.5555/app-hidden", "group", group).await;
    declare(
        &pool,
        "papers",
        paper,
        json!([{"scheme": "doi", "id": "app-hidden-paper"}]),
    )
    .await
    .unwrap();

    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role pool");
    // A bypass-shaped viewer is never stamped; a scoped one whose splice is
    // empty would test nothing. So read the crosswalk table itself, which no
    // predicate splices: only 423's policy decides.
    let count = |viewer: Viewer, external_id: &'static str| {
        let scoped = &scoped;
        async move {
            let mut read = scoped.read_as(&viewer).await.expect("stamped read");
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM external_identifiers WHERE external_id = $1",
            )
            .bind(external_id)
            .fetch_one(&mut *read)
            .await
            .expect("count");
            read.commit().await.expect("commit");
            n
        }
    };
    for (kind, external_id) in [
        ("claim", "app-hidden"),
        ("edge", "app-hidden-edge"),
        ("paper", "app-hidden-paper"),
    ] {
        assert_eq!(
            count(Viewer::resolve(&pool, member).await.unwrap(), external_id).await,
            1,
            "the member reads the {kind}'s crosswalk row"
        );
        assert_eq!(
            count(Viewer::resolve(&pool, stranger).await.unwrap(), external_id).await,
            0,
            "the stranger cannot read the {kind}, so not its crosswalk row either"
        );
    }

    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    for stmt in [
        "INSERT INTO external_identifiers (record_kind, record_id, scheme, external_id, \
         record_group_id, is_current) VALUES ('claim', gen_random_uuid(), 'doi', 'forged', \
         gen_random_uuid(), true)",
        "DELETE FROM external_identifiers",
        "UPDATE external_identifiers SET is_current = false",
    ] {
        let r = sqlx::query(stmt).execute(&app).await;
        assert_eq!(
            r.as_ref().err().and_then(sqlstate).as_deref(),
            Some("42501"),
            "the application role must not write the crosswalk: {stmt}: {r:?}"
        );
    }
}

/// One import of `content` under `doi` by `agent` into `group`, committed.
async fn import_as(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    doi: &ExternalRef,
    content: &str,
) -> ExternalImport {
    try_import_as(pool, agent, group, doi, content)
        .await
        .expect("import")
}

/// [`import_as`], committed only when it succeeds (rolled back otherwise).
async fn try_import_as(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    doi: &ExternalRef,
    content: &str,
) -> Result<ExternalImport, DbError> {
    try_import_with(pool, agent, TenancyDecl::group(group), doi, content).await
}

async fn try_import_with(
    pool: &PgPool,
    agent: Uuid,
    decl: TenancyDecl,
    doi: &ExternalRef,
    content: &str,
) -> Result<ExternalImport, DbError> {
    let claim = Claim::new(
        content.to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        TruthValue::new(0.7).expect("truth"),
    );
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let mut tx = pool.begin().await.expect("begin");
    let out = ExternalIdentityRepository::import_claim_conn(
        &mut tx,
        &viewer,
        None,
        ClaimImport {
            external: doi,
            claim: &claim,
            decl,
            signer_id: None,
            actor: SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
            reason: "re-import with changed content",
        },
    )
    .await?;
    tx.commit().await.expect("commit");
    Ok(out)
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_import_is_a_no_op_a_supersession_or_an_insert(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9import").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let doi = ext("doi", "10.5555/import");
    let import = |content: &'static str| import_as(&pool, agent, group, &doi, content);
    let claims_count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM claims WHERE agent_id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("count")
    };

    // New identity: inserted, and it declares the identity.
    let ExternalImport::Inserted {
        claim_id: first,
        created: true,
    } = import("the source says A").await
    else {
        panic!("a new identity inserts");
    };
    assert_eq!(rows_of(&pool, first).await.len(), 1);
    // A second identity on the same record, as another adapter would add.
    sqlx::query(
        "UPDATE claims SET properties = jsonb_set(properties, '{external}', \
         properties->'external' || '[{\"scheme\": \"remote-epigraph\", \"id\": \"r-1\"}]') \
         WHERE id = $1",
    )
    .bind(first)
    .execute(&pool)
    .await
    .expect("second identity");
    let before = claims_count().await;

    // Same identity, same content: nothing written.
    assert_eq!(
        import("the source says A").await,
        ExternalImport::Unchanged { claim_id: first }
    );
    assert_eq!(claims_count().await, before, "a no-op writes no claim");

    // Same identity, changed content: superseded with lineage.
    let ExternalImport::Superseded { old, new } = import("the source now says B").await else {
        panic!("changed content supersedes");
    };
    assert_eq!(old, first);
    let (supersedes, current): (Option<Uuid>, bool) =
        sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
            .bind(new)
            .fetch_one(&pool)
            .await
            .expect("successor");
    assert_eq!((supersedes, current), (Some(first), true));
    let successor = rows_of(&pool, new).await;
    assert_eq!(
        successor
            .iter()
            .map(|r| (r.1.as_str(), r.2.as_str(), r.5))
            .collect::<Vec<_>>(),
        vec![
            ("doi", "10.5555/import", true),
            ("remote-epigraph", "r-1", true)
        ],
        "the successor carries every identity of the retired record"
    );
    assert!(
        rows_of(&pool, first).await.iter().all(|r| !r.5),
        "the old record is lineage"
    );
    assert_eq!(
        resolve_ids(&pool, &viewer, "doi", "10.5555/import").await,
        vec![
            ("claim".to_string(), new, true),
            ("claim".to_string(), first, false)
        ],
        "resolution names the current holder first, then its lineage"
    );

    // And the successor's content is now the no-op baseline.
    assert_eq!(
        import("the source now says B").await,
        ExternalImport::Unchanged { claim_id: new }
    );
}

/// The supersede arm of an import credits the successor to the IMPORTER
/// (ownership P3): writer B of the team that holds A's imported record
/// re-imports the source with changed content. The successor is B's, the
/// retired record keeps A's credit, and the act's AUTHORED edge names B.
///
/// Red with `supersede_act_conn` binding the predecessor's author (the pre-P3
/// shape): the successor is credited to A.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_import_by_another_writer_is_credited_to_the_importer(pool: PgPool) {
    let (human, _) = fixture::seed_human_operator(&pool, "p3-import-admin").await;
    let team = fixture::verb_team_group(&pool, "p3-import-team", human).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "p3-importer-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "p3-importer-b").await;
    for agent in [a, b] {
        // A team member must be bound to a live human operator.
        sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
            .bind(agent)
            .bind(human)
            .execute(&pool)
            .await
            .expect("live link");
        fixture::verb_team_group_add(&pool, team, agent, "writer").await;
    }
    let doi = ext("doi", "10.5555/p3-import");

    let ExternalImport::Inserted {
        claim_id: first, ..
    } = import_as(&pool, a, team, &doi, "the source says A").await
    else {
        panic!("a new identity inserts");
    };
    let ExternalImport::Superseded { old, new } =
        import_as(&pool, b, team, &doi, "the source now says B").await
    else {
        panic!("changed content supersedes");
    };
    assert_eq!(old, first);
    let credit = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT agent_id, owner_group_id FROM claims WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("claim")
        }
    };
    assert_eq!(
        credit(first).await,
        (a, team),
        "the retired record keeps A's credit"
    );
    assert_eq!(
        credit(new).await,
        (b, team),
        "the successor is credited to its importer, in the record's group"
    );
    let act_sources: Vec<Uuid> = sqlx::query_scalar(
        "SELECT source_id FROM edges WHERE relationship = 'AUTHORED' \
           AND source_type = 'agent' AND target_type = 'claim' AND target_id = $1 \
           AND properties ? 'supersede_act'",
    )
    .bind(new)
    .fetch_all(&pool)
    .await
    .expect("act edge");
    assert_eq!(act_sources, vec![b], "the act edge names the importer");
}

/// A public import whose content two public claims hold takes the one of its
/// own owner group, whichever is older: the identity belongs to that group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_import_takes_its_own_groups_claim_first(pool: PgPool) {
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "k9other").await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9own").await;
    let mut conn = pool.acquire().await.expect("conn");
    let mut ids = Vec::new();
    for (author, owner) in [(other, other_group), (agent, group)] {
        let claim = Claim::new(
            "the source says O".to_string(),
            AgentId::from_uuid(author),
            [0u8; 32],
            TruthValue::new(0.7).expect("truth"),
        );
        ClaimRepository::create_strict(&mut conn, &claim, TenancyDecl::public(owner))
            .await
            .expect("a public claim");
        ids.push(claim.id.as_uuid());
    }

    let doi = ext("doi", "10.5555/own-first");
    let out = try_import_with(
        &pool,
        agent,
        TenancyDecl::public(group),
        &doi,
        "the source says O",
    )
    .await;
    assert!(
        matches!(&out, Ok(ExternalImport::Inserted { claim_id, created: false }) if *claim_id == ids[1]),
        "{out:?}, of {ids:?}"
    );
}

/// A source re-imported after its claim was retired (withdrawn, retracted)
/// with the identity gone: the content dedup finds the retired row, and
/// declaring the identity there would leave it with no current holder, so
/// every later import would land on the same retired row and never reach the
/// no-op. The import is refused instead, and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_import_never_declares_an_identity_on_a_retired_claim(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9retired").await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let doi = ext("doi", "10.5555/retired");
    let ExternalImport::Inserted {
        claim_id: first,
        created: true,
    } = import_as(&pool, agent, group, &doi, "the source says R").await
    else {
        panic!("a new identity inserts");
    };
    sqlx::query(
        "UPDATE claims SET properties = properties - 'external', is_current = false, \
         embedding = NULL, embedding_3072 = NULL WHERE id = $1",
    )
    .bind(first)
    .execute(&pool)
    .await
    .expect("retire without the identity");

    for attempt in 0..2 {
        let out = try_import_as(&pool, agent, group, &doi, "the source says R").await;
        let Err(DbError::InvalidData { reason }) = &out else {
            panic!("attempt {attempt}: a retired claim must not take the identity: {out:?}");
        };
        assert!(reason.contains("retired"), "{reason}");
    }
    assert!(
        rows_of(&pool, first).await.is_empty(),
        "the retired claim gained no crosswalk row"
    );
    assert!(
        resolve_ids(&pool, &viewer, "doi", "10.5555/retired")
            .await
            .is_empty(),
        "the identity names nothing"
    );
}

/// `docs/runbooks/423-undo.sql`, applied at head: the table, the function and
/// the nine triggers go, every record keeps its `properties.external`, a
/// write to a declaring record runs as before 423, and a second run changes
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_423_undo_removes_the_crosswalk_and_keeps_the_declarations(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9undo").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "a declared claim").await;
    declare(
        &pool,
        "claims",
        claim,
        json!([{"scheme": "doi", "id": "10.1000/undo"}]),
    )
    .await
    .expect("declare");

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/423-undo.sql"),
    )
    .expect("423-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of 423's undo applies at head: {e}"));
    }

    let (table, function, triggers): (Option<String>, Option<String>, i64) = sqlx::query_as(
        "SELECT to_regclass('public.external_identifiers')::text, \
                to_regprocedure('public.epigraph_sync_external_identifiers()')::text, \
                (SELECT count(*) FROM pg_catalog.pg_trigger \
                  WHERE tgname LIKE '%\\_external\\_identifiers\\_%' AND NOT tgisinternal)",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog probe");
    assert_eq!(table, None, "the crosswalk table is gone");
    assert_eq!(function, None, "the sync function is gone");
    assert_eq!(triggers, 0, "the nine sync triggers are gone");

    let kept: Value =
        sqlx::query_scalar("SELECT properties -> 'external' FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read back");
    assert_eq!(kept, json!([{"scheme": "doi", "id": "10.1000/undo"}]));
    declare(&pool, "claims", claim, json!("no longer validated"))
        .await
        .expect("with 423 undone, a write to properties.external is not validated");
}

/// Seal `claim` under `group`'s epoch 0, as the superuser: the ciphertext row
/// alone, the content left as it is, so what the act answers is that row.
async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seal");
}

/// A changed re-import supersedes the identity's holder with plaintext, so on
/// a holder sealed by this file's own [`seal`] it is refused (`SEAL01`) and
/// writes nothing, on the application role. That seal adds the ciphertext row
/// only and leaves the claim's body and properties as they were, so this holds
/// for that state and says nothing of any other. Once unsealed, the same
/// import supersedes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_import_does_not_supersede_a_sealed_holder(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9sealed").await;
    let doi = ext("doi", "10.5555/sealed");
    let ExternalImport::Inserted { claim_id: held, .. } =
        import_as(&pool, agent, group, &doi, "the source's first text").await
    else {
        panic!("a new identity inserts");
    };
    seal(&pool, held, group).await;

    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role pool");
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let claim = Claim::new(
        "the source's changed text".to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        TruthValue::new(0.7).expect("truth"),
    );
    let import = || ClaimImport {
        external: &doi,
        claim: &claim,
        decl: TenancyDecl::group(group),
        signer_id: None,
        actor: SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
        reason: "re-import with changed content",
    };

    let mut tx = scoped.begin_as(&viewer).await.expect("stamped tx");
    let out = ExternalIdentityRepository::import_claim_conn(&mut tx, &viewer, None, import()).await;
    let Err(DbError::Refused { kind, message }) = &out else {
        panic!("a sealed holder is not superseded in plaintext: {out:?}");
    };
    assert_eq!(*kind, epigraph_db::RefusalKind::State);
    assert!(message.starts_with("SEAL01: "), "{message}");
    // The refusal itself wrote nothing: even a commit leaves the holder as it was.
    tx.commit().await.expect("commit");
    let (current, successors): (bool, i64) = sqlx::query_as(
        "SELECT c.is_current, (SELECT count(*) FROM claims s WHERE s.supersedes = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(held)
    .fetch_one(&pool)
    .await
    .expect("the holder");
    assert_eq!((current, successors), (true, 0));

    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(held)
        .execute(&pool)
        .await
        .expect("unseal");
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped tx");
    let out = ExternalIdentityRepository::import_claim_conn(&mut tx, &viewer, None, import()).await;
    assert!(
        matches!(&out, Ok(ExternalImport::Superseded { old, .. }) if *old == held),
        "control: unsealed: {out:?}"
    );
    tx.commit().await.expect("commit");
}

/// A new identity whose content the content dedup finds on a sealed claim (the
/// ciphertext row alone, as [`seal`] leaves it) is not declared there: the
/// identity lives in the claim's properties, and a sealed claim is not edited
/// in place (`claim_sealed`). Once unsealed, the same import declares it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_identity_is_not_declared_on_a_sealed_claim(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k9sealednew").await;
    let text = "one text under two identities";
    let ExternalImport::Inserted { claim_id: held, .. } =
        import_as(&pool, agent, group, &ext("doi", "10.5555/one"), text).await
    else {
        panic!("a new identity inserts");
    };
    let before = rows_of(&pool, held).await.len();
    seal(&pool, held, group).await;

    let second = ext("doi", "10.5555/two");
    let out = try_import_as(&pool, agent, group, &second, text).await;
    let Err(DbError::Refused { message, .. }) = &out else {
        panic!("a sealed claim declares no new identity: {out:?}");
    };
    assert!(message.starts_with("claim_sealed: "), "{message}");
    assert_eq!(rows_of(&pool, held).await.len(), before);

    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(held)
        .execute(&pool)
        .await
        .expect("unseal");
    assert_eq!(
        import_as(&pool, agent, group, &second, text).await,
        ExternalImport::Inserted {
            claim_id: held,
            created: false
        },
        "control: unsealed"
    );
    assert_eq!(rows_of(&pool, held).await.len(), before + 1);
}
