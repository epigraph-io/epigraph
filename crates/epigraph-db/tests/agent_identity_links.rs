//! Migration 371: the admin-only, audited, reversible side link from a document
//! ingest's PERSON author record to the registered human it belongs to (backlog
//! 44146638, split 1/3 of a53ac5ca), through
//! `epigraph_db::repos::agent::AgentIdentityLinkRepository`.
//!
//! # What is under test
//!
//! * An instance admin (a live `role:platform-custodian`) links, unlinks and
//!   re-links a pair; each act writes exactly one `platform.custodial_act`
//!   row; unlink stamps `revoked_at` and keeps the row; no edge, claim or
//!   signature is written by either verb.
//! * A non-admin (a registered human that holds no custodian role, an
//!   unstamped session, a custodian whose human client was suspended, a
//!   custodian not elevated while admin scopes are armed) is refused `AIL01`,
//!   and nothing changes.
//! * Each refusal of the item text has its code: the ingest side not a person
//!   author record (`AIL03`: a role node, a system identity, an OAuth
//!   principal, an LLM agent (by profile or legacy source), an organization
//!   node in the provenance route's shape, the unkeyed LLM identity's
//!   `derived` key, a bound agent, no name-attached authorship; and the
//!   repository's key arms: a key not derived from the stored name, the
//!   legacy system constant), the human side not a registered
//!   human (`AIL04`), two humans (`AIL05`), a record already live-linked
//!   (`AIL06`), and the unlink refusals (`AIL07`, `AIL08`).
//! * The link grants no write authority: the human cannot supersede the
//!   record's claim before or after the link.
//! * The reader shows a live link only to a session that may see its human
//!   named; to an outsider it returns nothing.
//! * The catalog: FORCE, no application privilege, the definers' owner, path
//!   and grants; the undo.
//!
//! # Why the acts run as `epigraph_app`
//!
//! `#[sqlx::test]` connects as a superuser, which every privileged arm admits.
//! Every act and read is therefore made on an `epigraph_app` `ScopedPool`
//! transaction stamped from the caller's resolved viewer, as a request runs.
//! Fixture rows are seeded on the superuser pool. All names are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::pool::{ScopedPool, SessionGucMode};
use epigraph_db::repos::agent::AgentIdentityLinkRepository;
use epigraph_db::{DbError, RefusalKind, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_pool(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

async fn viewer(pool: &PgPool, who: Uuid) -> Viewer {
    Viewer::resolve(pool, who).await.expect("resolve viewer")
}

/// A registered human with a display name (profile `'group'`, as provisioning
/// writes it since 311).
async fn human(pool: &PgPool, name: &str) -> Uuid {
    let (a, _) = fixture::seed_human_operator(pool, name).await;
    sqlx::query("UPDATE agents SET display_name = $2, profile_visibility = 'group' WHERE id = $1")
        .bind(a)
        .bind(name)
        .execute(pool)
        .await
        .expect("name the human");
    a
}

/// A live instance admin: a registered human holding role:platform-custodian.
async fn admin(pool: &PgPool) -> Uuid {
    let a = human(pool, "Admin Custodian").await;
    fixture::make_custodian(pool, a).await;
    a
}

/// An agent with a personal group that can run a document ingest.
async fn ingester(pool: &PgPool) -> Uuid {
    let (a, _) = fixture::seed_agent_with_group(pool, "ingester").await;
    a
}

/// An author node as the document ingest creates it: the name-derived key of
/// `did_key_for_author(None, name)`, `key_kind = 'seed-derived'` (230).
async fn author_record(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    let (_, key) = epigraph_crypto::did_key::did_key_for_author(None, name);
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, $3, 'seed-derived')",
    )
    .bind(id)
    .bind(key.as_slice())
    .bind(name)
    .execute(pool)
    .await
    .expect("author record");
    id
}

async fn paper(pool: &PgPool, doi: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, $2, 'A Fixture Paper')")
        .bind(id)
        .bind(doi)
        .execute(pool)
        .await
        .expect("paper");
    id
}

/// One edge as the document ingest walk writes it (declared and marked), on an
/// `epigraph_app` transaction stamped as `writer`.
async fn ingest_edge(
    pool: &PgPool,
    writer: Uuid,
    src: (Uuid, &str),
    tgt: (Uuid, &str),
    rel: &str,
    props: Option<serde_json::Value>,
) -> Uuid {
    let scoped = app_pool(pool).await;
    let v = viewer(pool, writer).await;
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let (row, created) = epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        writer,
        src.0,
        src.1,
        tgt.0,
        tgt.1,
        rel,
        props,
    )
    .await
    .unwrap_or_else(|e| panic!("ingest {rel} edge as {writer}: {e}"));
    tx.commit().await.expect("commit");
    assert!(created, "CALIBRATION: the ingest wrote a new {rel} edge");
    row.id
}

/// The ingest's name-attached authorship of a fresh paper by `author`.
async fn authored_by_name(pool: &PgPool, author: Uuid) -> Uuid {
    let ing = ingester(pool).await;
    let p = paper(pool, &format!("10.9999/ail.{}", Uuid::new_v4())).await;
    ingest_edge(
        pool,
        ing,
        (author, "agent"),
        (p, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    p
}

/// A person author record the document ingest created: name-derived key and
/// one name-attached authorship.
async fn person_record(pool: &PgPool, name: &str) -> Uuid {
    let a = author_record(pool, name).await;
    authored_by_name(pool, a).await;
    a
}

async fn link_as(
    pool: &PgPool,
    who: Option<Uuid>,
    ingest: Uuid,
    target: Uuid,
    reason: &str,
) -> Result<epigraph_db::repos::agent::AgentIdentityLink, DbError> {
    let scoped = app_pool(pool).await;
    let v = match who {
        Some(w) => viewer(pool, w).await,
        None => fixture::public_viewer(pool).await,
    };
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = AgentIdentityLinkRepository::link_conn(&mut tx, &v, ingest, target, reason).await;
    if r.is_ok() {
        tx.commit().await.expect("commit");
    }
    r
}

async fn unlink_as(
    pool: &PgPool,
    who: Uuid,
    link: Uuid,
    reason: &str,
) -> Result<epigraph_db::repos::agent::AgentIdentityLink, DbError> {
    let scoped = app_pool(pool).await;
    let v = viewer(pool, who).await;
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = AgentIdentityLinkRepository::unlink_conn(&mut tx, link, reason).await;
    if r.is_ok() {
        tx.commit().await.expect("commit");
    }
    r
}

async fn live_links_as(
    pool: &PgPool,
    who: Uuid,
    ids: &[Uuid],
) -> Vec<epigraph_db::repos::agent::LiveAgentIdentityLink> {
    let scoped = app_pool(pool).await;
    let v = viewer(pool, who).await;
    let mut read = scoped.read_as(&v).await.expect("read_as");
    AgentIdentityLinkRepository::live_links_conn(&mut read, ids)
        .await
        .expect("live links")
}

/// The refusal's kind and code (the message opens with it).
fn refusal<T: std::fmt::Debug>(r: &Result<T, DbError>) -> (RefusalKind, String) {
    match r {
        Err(DbError::Refused { kind, message }) => (
            *kind,
            message.split_once(": ").map_or("", |(c, _)| c).to_string(),
        ),
        other => panic!("expected a designed refusal, got {other:?}"),
    }
}

/// The refusal's whole message, to tell which arm of a shared code fired.
fn message_of<T: std::fmt::Debug>(r: &Result<T, DbError>) -> String {
    match r {
        Err(DbError::Refused { message, .. }) => message.clone(),
        other => panic!("expected a designed refusal, got {other:?}"),
    }
}

async fn links_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM agent_identity_links")
        .fetch_one(pool)
        .await
        .expect("count links")
}

async fn audit_rows(pool: &PgPool, act: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'platform.custodial_act' AND details->>'act' = $1",
    )
    .bind(act)
    .fetch_one(pool)
    .await
    .expect("count audit rows")
}

/// `(edges, claims, edges with a signature)`: what neither verb may change.
async fn graph_census(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM edges), (SELECT count(*) FROM claims), \
                (SELECT count(*) FROM edges WHERE signature IS NOT NULL)",
    )
    .fetch_one(pool)
    .await
    .expect("graph census")
}

/// Admin success, the audit, unlink keeping the row, and a re-link.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_links_unlinks_and_relinks_writing_only_the_link_and_its_audit(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Imogen Rask").await;
    let record = person_record(&pool, "Imogen Rask").await;
    let before = graph_census(&pool).await;

    let link = link_as(&pool, Some(adm), record, person, "same ORCID on both")
        .await
        .expect("an admin links a person author record to its human");
    assert_eq!(
        (link.ingest_agent_id, link.human_agent_id),
        (record, person)
    );
    let (approved_by, revoked): (Uuid, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as("SELECT approved_by, revoked_at FROM agent_identity_links WHERE id = $1")
            .bind(link.link_id)
            .fetch_one(&pool)
            .await
            .expect("link row");
    assert_eq!(approved_by, adm, "approved_by is the admin's principal");
    assert!(revoked.is_none(), "a new link is live");
    assert_eq!(audit_rows(&pool, "agent.identity_link").await, 1);
    let assignment: Option<String> = sqlx::query_scalar(
        "SELECT details->>'assignment_id' FROM security_events \
          WHERE event_type = 'platform.custodial_act' AND details->>'act' = 'agent.identity_link'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit row");
    assert!(
        assignment.is_some(),
        "the audit row names the custodian assignment"
    );

    let un = unlink_as(&pool, adm, link.link_id, "linked in error")
        .await
        .expect("an admin unlinks");
    assert_eq!(un, link);
    let (revoked_at, revoked_by, why): (
        Option<chrono::DateTime<chrono::Utc>>,
        Option<Uuid>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT revoked_at, revoked_by, revoke_reason FROM agent_identity_links WHERE id = $1",
    )
    .bind(link.link_id)
    .fetch_one(&pool)
    .await
    .expect("the unlinked row stays");
    assert!(revoked_at.is_some(), "unlink sets revoked_at");
    assert_eq!(revoked_by, Some(adm));
    assert_eq!(why.as_deref(), Some("linked in error"));
    assert_eq!(audit_rows(&pool, "agent.identity_unlink").await, 1);

    let again = link_as(&pool, Some(adm), record, person, "confirmed after all")
        .await
        .expect("an unlinked pair links again");
    assert_ne!(again.link_id, link.link_id, "a re-link is a new row");
    assert_eq!(links_rows(&pool).await, 2, "the history stays");
    assert_eq!(audit_rows(&pool, "agent.identity_link").await, 2);

    assert_eq!(
        graph_census(&pool).await,
        before,
        "neither verb writes or changes an edge, a claim or a signature"
    );
}

/// A registered human without the custodian role, and an unstamped session,
/// are refused AIL01 and change nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_admin_is_refused_and_nothing_changes(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Oskar Venn").await;
    let record = person_record(&pool, "Oskar Venn").await;

    let r = link_as(&pool, Some(person), record, person, "it is me").await;
    assert_eq!(refusal(&r), (RefusalKind::Authority, "AIL01".to_string()));
    let r = link_as(&pool, None, record, person, "anonymous").await;
    assert_eq!(refusal(&r), (RefusalKind::Authority, "AIL01".to_string()));
    assert_eq!(links_rows(&pool).await, 0);
    assert_eq!(audit_rows(&pool, "agent.identity_link").await, 0);

    // Nor may a non-admin unlink one an admin made.
    let link = link_as(&pool, Some(adm), record, person, "fixture")
        .await
        .expect("admin link");
    let r = unlink_as(&pool, person, link.link_id, "undo it").await;
    assert_eq!(refusal(&r), (RefusalKind::Authority, "AIL01".to_string()));
    let live: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM agent_identity_links WHERE id = $1")
            .bind(link.link_id)
            .fetch_one(&pool)
            .await
            .expect("row");
    assert!(live.is_none(), "a refused unlink leaves the link live");

    // The custodian itself, on a read-write REPEATABLE READ transaction:
    // 361's `epigraph_is_instance_admin` answers false there (a snapshot-old
    // assignment), so the gate refuses although the assignment is live.
    let record2 = person_record(&pool, "Oskar Venn Two").await;
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let mut conn = app.acquire().await.expect("app connection");
    sqlx::query("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *conn)
        .await
        .expect("begin");
    sqlx::query("SELECT pg_catalog.set_config('epigraph.principal_id', $1, true)")
        .bind(adm.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp the custodian");
    let v = viewer(&pool, adm).await;
    let r = AgentIdentityLinkRepository::link_conn(&mut conn, &v, record2, person, "rr").await;
    assert_eq!(refusal(&r), (RefusalKind::Authority, "AIL01".to_string()));
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    drop(conn);

    // A custodian whose human client was suspended after the grant: the
    // assignment row is still live, but the actor is no longer the registered
    // human 130's recorder requires of a custodial act (its CUS04), and 123's
    // `epigraph_live_role_assignment` (under `epigraph_is_instance_admin`)
    // already answers it no assignment. A pin of that parity.
    let lapsed = human(&pool, "Lapsed Custodian").await;
    fixture::make_custodian(&pool, lapsed).await;
    sqlx::query("UPDATE oauth_clients SET status = 'suspended' WHERE agent_id = $1")
        .bind(lapsed)
        .execute(&pool)
        .await
        .expect("suspend the custodian's human client");
    let r = link_as(&pool, Some(lapsed), record2, person, "lapsed").await;
    assert_eq!(
        refusal(&r),
        (RefusalKind::Authority, "AIL01".to_string()),
        "a custodian that is no longer a registered human"
    );

    // While admin scopes are armed (128), a live custodian whose session is
    // not elevated is refused.
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT public.epigraph_set_admin_scope_enforcement(true, 'fixture')")
            .execute(&mut *conn)
            .await
            .expect("arm admin scopes");
        (conn, ())
    })
    .await;
    let r = link_as(&pool, Some(adm), record2, person, "armed").await;
    assert_eq!(
        refusal(&r),
        (RefusalKind::Authority, "AIL01".to_string()),
        "armed, not elevated"
    );
    let r = unlink_as(&pool, adm, link.link_id, "armed").await;
    assert_eq!(
        refusal(&r),
        (RefusalKind::Authority, "AIL01".to_string()),
        "armed, not elevated: unlink"
    );
    assert_eq!(links_rows(&pool).await, 1, "only the admin's one link");
    assert_eq!(audit_rows(&pool, "agent.identity_link").await, 1);
}

/// A key-arm refusal (decided after the definer accepted the call) rolls the
/// definer's link and audit row back, even when the caller then commits. The
/// record's key is the name key of a DIFFERENT name than the one it stores,
/// so the definer accepts it and only the repository's key arm refuses.
#[sqlx::test(migrations = "../../migrations")]
async fn a_key_refusal_leaves_nothing_behind_on_a_committed_transaction(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Vera Lusk").await;
    let mismatched = Uuid::new_v4();
    let (_, other_key) = epigraph_crypto::did_key::did_key_for_author(None, "Lusk Works Other");
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, 'Lusk Works', 'seed-derived')",
    )
    .bind(mismatched)
    .bind(other_key.as_slice())
    .execute(&pool)
    .await
    .expect("a record whose key is not its stored name's");
    authored_by_name(&pool, mismatched).await;

    let scoped = app_pool(&pool).await;
    let v = viewer(&pool, adm).await;
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let r = AgentIdentityLinkRepository::link_conn(&mut tx, &v, mismatched, person, "probe").await;
    assert_eq!(refusal(&r), (RefusalKind::Input, "AIL03".to_string()));
    assert!(
        message_of(&r).contains("no name- or ORCID-derived author key"),
        "the repository's key arm refused it: {r:?}"
    );
    tx.commit()
        .await
        .expect("the transaction is still usable and commits");
    assert_eq!(
        links_rows(&pool).await,
        0,
        "no link row survives the refusal"
    );
    assert_eq!(
        audit_rows(&pool, "agent.identity_link").await,
        0,
        "no audit row survives the refusal"
    );
}

/// An author node with a random key, as the ingest makes one it matched on
/// ORCID: only a name-attached public authorship, and no record of the ingest.
async fn random_key_author(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, $3, 'seed-derived')",
    )
    .bind(id)
    .bind(
        epigraph_crypto::AgentSigner::generate()
            .public_key()
            .as_slice(),
    )
    .bind(name)
    .execute(pool)
    .await
    .expect("author node");
    authored_by_name(pool, id).await;
    id
}

/// The ingest's own record of `author`, by ORCID, on its `authored` edge to a
/// fresh paper. Returns the edge.
async fn recorded_by_orcid(pool: &PgPool, author: Uuid) -> Uuid {
    let ing = ingester(pool).await;
    let p = paper(pool, &format!("10.9999/ail.orcid.{}", Uuid::new_v4())).await;
    let scoped = app_pool(pool).await;
    let v = viewer(pool, ing).await;
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    epigraph_db::create_ingest_author_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        ing,
        author,
        p,
        Some(serde_json::json!({"position": 0, "role": "author"})),
        Some(&epigraph_db::AuthorRecord::Orcid {
            orcid: "0000-0002-1825-0097".to_string(),
            spelling: "A. Quill".to_string(),
        }),
    )
    .await
    .expect("recorded authorship");
    tx.commit().await.expect("commit");
    sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1 AND target_id = $2")
        .bind(author)
        .bind(p)
        .fetch_one(pool)
        .await
        .expect("the recording edge")
}

/// An author the document ingest matched on ORCID holds a random key: the
/// ingest's own record on its `authored` edge is what makes it an author
/// record, here and on its card.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_the_ingest_recorded_by_orcid_can_be_linked(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Ada Quill").await;
    let record = random_key_author(&pool, "A. Quill").await;
    let r = link_as(&pool, Some(adm), record, person, "same ORCID").await;
    assert_eq!(
        refusal(&r),
        (RefusalKind::Input, "AIL03".to_string()),
        "CALIBRATION: without the record it is not an author record"
    );

    recorded_by_orcid(&pool, record).await;
    link_as(&pool, Some(adm), record, person, "same ORCID")
        .await
        .expect("linked");
    assert_eq!(links_rows(&pool).await, 1);
}

/// Only a PUBLIC record of the ingest vouches for a random key. One private to
/// the caller's own group, which the caller reads, is refused as it is for a
/// caller who cannot see it; a public record beside it is accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_private_to_the_callers_own_group_does_not_vouch(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Ada Quill").await;
    let record = random_key_author(&pool, "A. Quill").await;
    let edge = recorded_by_orcid(&pool, record).await;
    let v = viewer(&pool, adm).await;
    let own = *v.writable_groups().first().expect("the admin's own group");
    sqlx::query("UPDATE edges SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(own)
        .execute(&pool)
        .await
        .expect("make the record private");
    let sees = {
        let scoped = app_pool(&pool).await;
        let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
        epigraph_db::IngestAuthorRepository::recorded_conn(&mut tx, &v, &[record])
            .await
            .expect("read the record")
    };
    assert_eq!(sees, [record], "CALIBRATION: the caller reads the record");

    let r = link_as(&pool, Some(adm), record, person, "private record").await;
    assert_eq!(refusal(&r), (RefusalKind::Input, "AIL03".to_string()));
    assert!(
        message_of(&r).contains("no author record of its ingest"),
        "the repository's key arm refused it: {r:?}"
    );
    assert_eq!(links_rows(&pool).await, 0);

    recorded_by_orcid(&pool, record).await;
    link_as(&pool, Some(adm), record, person, "public record")
        .await
        .expect("linked");
    assert_eq!(links_rows(&pool).await, 1);
}

/// Every refusal of the item text has its code, and none changes anything.
#[sqlx::test(migrations = "../../migrations")]
async fn each_refusal_has_its_code(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Paz Oriel").await;
    let other_human = human(&pool, "Quill Dane").await;
    let input = |code: &str| (RefusalKind::Input, code.to_string());

    // AIL02: blank reason, the same agent twice, an unknown id.
    let record = person_record(&pool, "Paz Oriel").await;
    assert_eq!(
        refusal(&link_as(&pool, Some(adm), record, person, "  ").await),
        input("AIL02")
    );
    assert_eq!(
        refusal(&link_as(&pool, Some(adm), record, record, "self").await),
        input("AIL02"),
        "the same agent on both sides"
    );
    let unknown = Uuid::new_v4();
    assert_eq!(
        refusal(&link_as(&pool, Some(adm), unknown, person, "nobody").await),
        input("AIL02")
    );

    // AIL03, the definer's arms. Each candidate has a name-derived key and a
    // name-attached authorship, so only the named fact refuses it.
    let role_node = person_record(&pool, "Role Node Person").await;
    sqlx::query("UPDATE agents SET agent_type = 'role' WHERE id = $1")
        .bind(role_node)
        .execute(&pool)
        .await
        .expect("role node");
    let system = person_record(&pool, "System Person").await;
    assert!(fixture::register_system_agent(&pool, system).await);
    let oauth = person_record(&pool, "Oauth Person").await;
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id) \
         VALUES ($1, 'fixture agent client', 'agent', ARRAY['claims:read'], 'pending', $2)",
    )
    .bind(format!("fixture-agent-{oauth}"))
    .bind(oauth)
    .execute(&pool)
    .await
    .expect("an OAuth client of the record");
    let llm = person_record(&pool, "Llm Person").await;
    sqlx::query(
        "UPDATE agents SET properties = properties || '{\"llm_model\": \"m\"}'::jsonb \
          WHERE id = $1",
    )
    .bind(llm)
    .execute(&pool)
    .await
    .expect("llm model");
    let bound = person_record(&pool, "Bound Person").await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, bound, other_human)
        .await
        .expect("operator link");
    drop(conn);
    // An organization node exactly as the provenance route writes it
    // (`find_or_create_org_agent`): display name `org:<normalized>`, the
    // `organization` label, and the name key of that same string, so its key
    // IS name-derived from its stored name and only the definer's org arm
    // refuses it. A second one carries the display name alone.
    let org_name = format!(
        "org:{}",
        epigraph_crypto::did_key::normalize_author_name("Acme Labs")
    );
    let org = author_record(&pool, &org_name).await;
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .expect("org label");
    authored_by_name(&pool, org).await;
    let org_unlabelled = person_record(&pool, "org:borel_institute").await;
    // The unkeyed LLM identity as stored since 161: an `llm-agent:` key of
    // kind `derived`, no `llm_model` on the profile.
    let unkeyed_llm = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, 'Helper Model', 'derived')",
    )
    .bind(unkeyed_llm)
    .bind(
        epigraph_crypto::did_key::keypair_from_llm_agent("fixture-model", "a prompt")
            .public_key()
            .as_slice(),
    )
    .execute(&pool)
    .await
    .expect("unkeyed LLM identity");
    authored_by_name(&pool, unkeyed_llm).await;
    // The legacy LLM identity (the old epigraph-mcp create path): a person
    // name key, `source = 'mcp-llm-agent'`, no `llm_model`.
    let legacy_llm = person_record(&pool, "Legacy Llm Person").await;
    sqlx::query(
        "UPDATE agents SET properties = properties || '{\"source\": \"mcp-llm-agent\"}'::jsonb \
          WHERE id = $1",
    )
    .bind(legacy_llm)
    .execute(&pool)
    .await
    .expect("legacy llm source");
    let unauthored = author_record(&pool, "Unauthored Person").await;
    let explicit = author_record(&pool, "Explicit Person").await;
    {
        let ing = ingester(&pool).await;
        let p = paper(&pool, "10.9999/ail.explicit").await;
        ingest_edge(
            &pool,
            ing,
            (explicit, "agent"),
            (p, "paper"),
            "authored",
            Some(serde_json::json!({"position": 0, "explicit_agent_id": true})),
        )
        .await;
    }
    for (who, what, arm) in [
        (role_node, "a role node", "is a role node"),
        (
            system,
            "a registered system identity",
            "is a registered system identity",
        ),
        (oauth, "an OAuth principal", "is an OAuth principal"),
        (llm, "an LLM agent", "is an LLM agent"),
        (legacy_llm, "a legacy LLM agent", "is an LLM agent"),
        (
            org,
            "a production-shape org node",
            "is an organization node",
        ),
        (
            org_unlabelled,
            "an org: display name",
            "is an organization node",
        ),
        (unkeyed_llm, "the unkeyed LLM identity", "is a derived key"),
        (
            bound,
            "an agent bound to a human",
            "is an agent bound to a human",
        ),
        (
            unauthored,
            "no name-attached authorship",
            "no in-force authorship",
        ),
        (
            explicit,
            "only an explicit-id authorship",
            "no in-force authorship",
        ),
    ] {
        let r = link_as(&pool, Some(adm), who, person, "probe").await;
        assert_eq!(refusal(&r), input("AIL03"), "{what}");
        assert!(
            message_of(&r).contains(arm),
            "{what}: the definer's own arm refused it: {r:?}"
        );
    }

    // AIL03, the key arms the repository decides after the definer accepted
    // the call (and rolls back): a key that is not its stored name's, and the
    // legacy system constant, each with a name-attached authorship.
    let mismatched = Uuid::new_v4();
    let (_, other_key) = epigraph_crypto::did_key::did_key_for_author(None, "Acme Labs Other");
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, 'Acme Labs', 'seed-derived')",
    )
    .bind(mismatched)
    .bind(other_key.as_slice())
    .execute(&pool)
    .await
    .expect("a record whose key is not its stored name's");
    authored_by_name(&pool, mismatched).await;
    let legacy = Uuid::new_v4();
    let legacy_key = epigraph_db::repos::system_agent::SystemAgentRole::ALL[0].legacy_public_key();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, 'workflow-ingest-system', 'seed-derived') \
         ON CONFLICT (public_key) DO NOTHING",
    )
    .bind(legacy)
    .bind(legacy_key.as_slice())
    .execute(&pool)
    .await
    .expect("legacy constant");
    let legacy: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE public_key = $1")
        .bind(legacy_key.as_slice())
        .fetch_one(&pool)
        .await
        .expect("the legacy key's agent");
    authored_by_name(&pool, legacy).await;
    for (who, what, arm) in [
        (
            mismatched,
            "a key not derived from its stored name",
            "no name- or ORCID-derived author key",
        ),
        (
            legacy,
            "the legacy system constant",
            "legacy public-constant key",
        ),
    ] {
        let r = link_as(&pool, Some(adm), who, person, "probe").await;
        assert_eq!(refusal(&r), input("AIL03"), "{what}");
        assert!(
            message_of(&r).contains(arm),
            "{what}: the repository's key arm refused it: {r:?}"
        );
    }

    // AIL04: the human side is not a registered human (here, another
    // ingest record).
    let record2 = person_record(&pool, "Rhea Tull").await;
    assert_eq!(
        refusal(&link_as(&pool, Some(adm), record, record2, "two records").await),
        input("AIL04")
    );
    // AIL05: two registered humans.
    assert_eq!(
        refusal(&link_as(&pool, Some(adm), other_human, person, "two people").await),
        input("AIL05")
    );

    // AIL06: already live-linked, to the same human or another.
    let link = link_as(&pool, Some(adm), record, person, "fixture")
        .await
        .expect("link");
    for target in [person, other_human] {
        let r = link_as(&pool, Some(adm), record, target, "again").await;
        assert_eq!(
            refusal(&r),
            (RefusalKind::State, "AIL06".to_string()),
            "a live-linked record"
        );
    }

    // AIL07 / AIL08: unlink an unknown link, and one twice.
    assert_eq!(
        refusal(&unlink_as(&pool, adm, Uuid::new_v4(), "nothing").await),
        input("AIL07")
    );
    unlink_as(&pool, adm, link.link_id, "done")
        .await
        .expect("unlink");
    assert_eq!(
        refusal(&unlink_as(&pool, adm, link.link_id, "again").await),
        (RefusalKind::State, "AIL08".to_string())
    );

    assert_eq!(
        links_rows(&pool).await,
        1,
        "only the one fixture link was made"
    );
    assert_eq!(audit_rows(&pool, "agent.identity_link").await, 1);
    assert_eq!(audit_rows(&pool, "agent.identity_unlink").await, 1);
}

/// The link grants no write authority: the human cannot supersede the linked
/// record's claim, before or after the link, and the claim stays current.
#[sqlx::test(migrations = "../../migrations")]
async fn the_human_cannot_supersede_a_linked_claim_through_the_link(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Sela Marr").await;
    let record = person_record(&pool, "Sela Marr").await;
    let claim = fixture::seed_public_claim(&pool, record, "a finding of the author").await;

    async fn supersede_as(pool: &PgPool, who: Uuid, old: Uuid) -> Result<Uuid, DbError> {
        let scoped = app_pool(pool).await;
        let v = viewer(pool, who).await;
        let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
        let r = epigraph_db::ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            epigraph_core::ClaimId::from_uuid(old),
            "a revision by the linked human",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "through the link",
            epigraph_db::SupersedeActor::new(who, epigraph_db::SupersedeTool::SupersedeClaim),
        )
        .await;
        if r.is_ok() {
            tx.commit().await.expect("commit");
        }
        r.map(|(new, _)| new)
    }
    async fn current(pool: &PgPool, id: Uuid) -> bool {
        sqlx::query_scalar("SELECT COALESCE(is_current, true) FROM claims WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("claim")
    }

    assert!(
        supersede_as(&pool, person, claim).await.is_err(),
        "CALIBRATION: unlinked, the human may not supersede the record's claim"
    );
    link_as(&pool, Some(adm), record, person, "fixture")
        .await
        .expect("link");
    let r = supersede_as(&pool, person, claim).await;
    assert!(
        r.is_err(),
        "linked, the human still may not supersede the record's claim: {r:?}"
    );
    assert!(current(&pool, claim).await, "the claim stays current");
}

/// The reader shows a live link only where its human is named to the session.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reader_shows_a_link_only_where_its_human_is_named(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Tamsin Holt").await;
    let record = person_record(&pool, "Tamsin Holt").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;
    let link = link_as(&pool, Some(adm), record, person, "fixture")
        .await
        .expect("link");

    let mine = live_links_as(&pool, person, &[record]).await;
    assert_eq!(mine.len(), 1, "the human sees its own link");
    assert_eq!(mine[0].link_id, link.link_id);
    assert_eq!(mine[0].human_agent_id, person);
    assert_eq!(
        live_links_as(&pool, person, &[person]).await.len(),
        1,
        "by either side"
    );
    assert!(
        live_links_as(&pool, outsider, &[record, person])
            .await
            .is_empty(),
        "an outsider the human is not named to sees no link"
    );

    unlink_as(&pool, adm, link.link_id, "done")
        .await
        .expect("unlink");
    assert!(
        live_links_as(&pool, person, &[record]).await.is_empty(),
        "an unlinked pair reads as never linked"
    );
}

/// The catalog: FORCE, no application privilege at all, append-only, the
/// definers' shape and grants.
#[sqlx::test(migrations = "../../migrations")]
async fn migration_371_is_forced_definer_only_and_append_only(pool: PgPool) {
    let (forced, enabled): (bool, bool) = sqlx::query_as(
        "SELECT relforcerowsecurity, relrowsecurity FROM pg_class \
          WHERE oid = 'public.agent_identity_links'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_class");
    assert!(forced && enabled, "row security is ENABLEd and FORCEd");
    for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
        let has: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('epigraph_app', 'public.agent_identity_links', $1)",
        )
        .bind(privilege)
        .fetch_one(&pool)
        .await
        .expect("privilege");
        assert!(!has, "epigraph_app holds no {privilege} on the table");
    }
    for (sig, app) in [
        (
            "public.epigraph_link_agent_identity(uuid, uuid, text)",
            true,
        ),
        ("public.epigraph_unlink_agent_identity(uuid, text)", true),
        ("public.epigraph_agent_identity_links_of(uuid[])", true),
        ("public.epigraph_agent_identity_link_admin()", false),
    ] {
        let (secdef, owner, config): (bool, String, Option<Vec<String>>) = sqlx::query_as(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.proconfig \
               FROM pg_proc p WHERE p.oid = $1::regprocedure",
        )
        .bind(sig)
        .fetch_one(&pool)
        .await
        .expect("pg_proc");
        assert!(secdef, "{sig} is SECURITY DEFINER");
        assert_eq!(owner, "epigraph_maintenance", "{sig} owner");
        assert_eq!(
            config,
            Some(vec!["search_path=pg_catalog, pg_temp".to_string()]),
            "{sig} search path"
        );
        let (public, app_exec): (bool, bool) = sqlx::query_as(
            "SELECT has_function_privilege('public', $1::regprocedure, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', $1::regprocedure, 'EXECUTE')",
        )
        .bind(sig)
        .fetch_one(&pool)
        .await
        .expect("grants");
        assert!(!public, "{sig}: EXECUTE revoked from PUBLIC");
        assert_eq!(app_exec, app, "{sig}: EXECUTE to epigraph_app");
    }

    // Append-only for every role short of disabling triggers.
    let adm = admin(&pool).await;
    let person = human(&pool, "Una Brisk").await;
    let record = person_record(&pool, "Una Brisk").await;
    let link = link_as(&pool, Some(adm), record, person, "fixture")
        .await
        .expect("link");
    let del = sqlx::query("DELETE FROM agent_identity_links WHERE id = $1")
        .bind(link.link_id)
        .execute(&pool)
        .await;
    assert!(
        del.as_ref()
            .err()
            .and_then(|e| e.as_database_error())
            .is_some_and(|d| d.message().starts_with("AIL09")),
        "DELETE is refused even to a superuser: {del:?}"
    );
    let moved = sqlx::query("UPDATE agent_identity_links SET human_agent_id = $2 WHERE id = $1")
        .bind(link.link_id)
        .bind(adm)
        .execute(&pool)
        .await;
    assert!(
        moved
            .as_ref()
            .err()
            .and_then(|e| e.as_database_error())
            .is_some_and(|d| d.message().starts_with("AIL09")),
        "a link is never re-pointed: {moved:?}"
    );
}

/// The undo runbook takes every 371 object back out, twice.
#[sqlx::test(migrations = "../../migrations")]
async fn the_371_undo_removes_every_object(pool: PgPool) {
    let undo = include_str!("../../../docs/runbooks/371-undo.sql");
    for _ in 0..2 {
        sqlx::raw_sql(undo).execute(&pool).await.expect("undo");
    }
    let table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.agent_identity_links')::text")
            .fetch_one(&pool)
            .await
            .expect("regclass");
    assert!(table.is_none(), "the table is dropped");
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT proname::text FROM pg_proc WHERE pronamespace = 'public'::regnamespace \
            AND proname IN ('epigraph_link_agent_identity', 'epigraph_unlink_agent_identity', \
                            'epigraph_agent_identity_links_of', \
                            'epigraph_agent_identity_link_admin', \
                            'epigraph_agent_identity_links_guard')",
    )
    .fetch_all(&pool)
    .await
    .expect("pg_proc");
    assert!(left.is_empty(), "371 functions left behind: {left:?}");
}

// ===========================================================================
// The agent card and find_agent (backlog 22e299fa, split 3/3 of a53ac5ca)
// ===========================================================================

/// The case's shape: an ingest record with a name-derived key, ONE paper it
/// authored, and three claims that paper asserts and the record is attributed,
/// all written by one ingester's document ingest. Two claims are public; the
/// third is private to the ingester's own group. A second paper's authorship
/// is private to that group too, so a viewer outside it counts one paper, not
/// two. Returns `(record, ingester, paper)`.
async fn ingested_author(pool: &PgPool, name: &str) -> (Uuid, Uuid, Uuid) {
    let record = author_record(pool, name).await;
    let (ing, ing_group) = fixture::seed_agent_with_group(pool, "ingester").await;
    let p = paper(pool, &format!("10.9999/ail.card.{}", Uuid::new_v4())).await;
    ingest_edge(
        pool,
        ing,
        (record, "agent"),
        (p, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    let claims = [
        fixture::seed_public_claim(pool, ing, "a first public finding").await,
        fixture::seed_public_claim(pool, ing, "a second public finding").await,
        fixture::seed_group_claim(pool, ing, ing_group, "a private finding").await,
    ];
    for c in claims {
        ingest_edge(pool, ing, (p, "paper"), (c, "claim"), "asserts", None).await;
        ingest_edge(
            pool,
            ing,
            (record, "agent"),
            (c, "claim"),
            "asserts",
            Some(serde_json::json!({"role": "author", "source": "document_attribution"})),
        )
        .await;
    }
    let hidden = paper(pool, &format!("10.9999/ail.card.hidden.{}", Uuid::new_v4())).await;
    let e = ingest_edge(
        pool,
        ing,
        (record, "agent"),
        (hidden, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    fixture_private_edge(pool, e, ing_group).await;
    (record, ing, p)
}

/// Force an edge private to `group` (070's trigger stamps an INSERT from its
/// endpoints, as `fixture::seed_edge_owned_by` explains).
async fn fixture_private_edge(pool: &PgPool, edge: Uuid, group: Uuid) {
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(group)
    .execute(pool)
    .await
    .expect("force the edge private");
}

/// The human `name`, with its profile opted in to `'public'` (migration 320's
/// consent stamp), so it is named to every reader.
async fn public_human(pool: &PgPool, name: &str) -> Uuid {
    let h = human(pool, name).await;
    sqlx::query(
        "UPDATE agents SET profile_visibility = 'public', profile_public_consented_at = now() \
          WHERE id = $1",
    )
    .bind(h)
    .execute(pool)
    .await
    .expect("opt in");
    h
}

async fn card_as(pool: &PgPool, who: Uuid, id: Uuid) -> epigraph_db::AgentCard {
    let scoped = app_pool(pool).await;
    let v = viewer(pool, who).await;
    let mut read = scoped.read_as(&v).await.expect("read_as");
    epigraph_db::AgentLookupRepository::card(&mut read, &v, id)
        .await
        .expect("card")
        .expect("an existing agent")
}

async fn find_as(pool: &PgPool, who: Uuid, name: &str) -> Vec<epigraph_db::AgentCard> {
    find_kind_as(pool, who, name, None).await
}

async fn find_kind_as(
    pool: &PgPool,
    who: Uuid,
    name: &str,
    kind: Option<&str>,
) -> Vec<epigraph_db::AgentCard> {
    let scoped = app_pool(pool).await;
    let v = viewer(pool, who).await;
    let mut read = scoped.read_as(&v).await.expect("read_as");
    let q = epigraph_db::FindAgentQuery::new(name, kind, None, None).expect("query");
    epigraph_db::AgentLookupRepository::find(&mut read, &v, &q)
        .await
        .expect("find")
        .results
        .into_iter()
        .map(|h| h.card)
        .collect()
}

fn ids_of(cards: &[epigraph_db::AgentCard]) -> Vec<Uuid> {
    cards.iter().map(|c| c.id).collect()
}

/// The human card lists the linked record and counts its paper and asserted
/// claims, each reader only what it can read (the ingester, a member of the
/// private group, counts two papers and three claims; an outsider one paper
/// and two claims, never the hidden ones);
/// `find_agent` answers one person listing the record, and the record is
/// still its own card by id. After unlink the cards split again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_linked_records_rows_count_on_the_human_card_and_find_folds_it(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = public_human(&pool, "Wren Halloway").await;
    let (record, ing, _paper) = ingested_author(&pool, "Wren Halloway").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;

    // CALIBRATION, before the link: two people, the record carrying the rows.
    let before = find_as(&pool, outsider, "Wren Halloway").await;
    assert_eq!(
        ids_of(&before).len(),
        2,
        "unlinked, the person and the record are two cards"
    );
    let rec = card_as(&pool, ing, record).await;
    assert_eq!(
        (rec.counts.authored_papers, rec.counts.asserted_claims),
        (2, 3)
    );
    let h = card_as(&pool, outsider, person).await;
    assert_eq!((h.counts.authored_papers, h.counts.asserted_claims), (0, 0));
    assert!(h.linked_identities.is_empty());

    let link = link_as(&pool, Some(adm), record, person, "same ORCID")
        .await
        .expect("link");

    // The human's card, for a reader who can read the private claim and one
    // who cannot.
    let inside = card_as(&pool, ing, person).await;
    assert_eq!(inside.linked_identities.len(), 1, "{inside:?}");
    assert_eq!(inside.linked_identities[0].agent_id, record);
    assert_eq!(inside.linked_identities[0].link_id, link.link_id);
    assert_eq!(
        inside.linked_identities[0].display_name.as_deref(),
        Some("Wren Halloway")
    );
    assert_eq!(
        (inside.counts.authored_papers, inside.counts.asserted_claims),
        (2, 3),
        "a member of the private group counts both papers and all three claims"
    );
    let outside = card_as(&pool, outsider, person).await;
    assert_eq!(outside.linked_identities.len(), 1);
    assert_eq!(
        (
            outside.counts.authored_papers,
            outside.counts.asserted_claims
        ),
        (1, 2),
        "an outsider counts only what it can read: never the paper or claim of a group \
         it cannot see"
    );

    // find_agent: one person, listing the record.
    let found = find_as(&pool, outsider, "Wren Halloway").await;
    assert_eq!(
        ids_of(&found),
        vec![person],
        "the record folds into its human"
    );
    assert_eq!(found[0].linked_identities[0].agent_id, record);
    assert_eq!(found[0].counts.asserted_claims, 2);
    // A `kind` filter decides on the card it would answer: a record folds
    // only into a human the filter keeps, so `kind = ingest_author` still
    // answers the record itself, and `kind = human` the folded person (asked
    // by the person, to whom its own kind is disclosed; an outsider reads it
    // `unknown`).
    assert_eq!(
        ids_of(&find_kind_as(&pool, outsider, "Wren Halloway", Some("ingest_author")).await),
        vec![record],
        "kind = ingest_author still finds the linked record"
    );
    assert_eq!(
        ids_of(&find_kind_as(&pool, person, "Wren Halloway", Some("ingest_author")).await),
        vec![record],
        "the person's own kind = ingest_author search finds the record, not itself"
    );
    let humans = find_kind_as(&pool, person, "Wren Halloway", Some("human")).await;
    assert_eq!(ids_of(&humans), vec![person], "{humans:?}");
    assert_eq!(humans[0].linked_identities[0].agent_id, record);

    // The record by id is still its own card, naming its human.
    let rec = card_as(&pool, outsider, record).await;
    assert_eq!(rec.id, record);
    assert_eq!(rec.linked_to.as_ref().map(|l| l.agent_id), Some(person));
    assert_eq!(
        (rec.counts.authored_papers, rec.counts.asserted_claims),
        (1, 2)
    );

    // Unlink: the cards split again.
    unlink_as(&pool, adm, link.link_id, "done")
        .await
        .expect("unlink");
    let h = card_as(&pool, ing, person).await;
    assert!(h.linked_identities.is_empty());
    assert_eq!((h.counts.authored_papers, h.counts.asserted_claims), (0, 0));
    assert!(card_as(&pool, outsider, record).await.linked_to.is_none());
    let mut after = ids_of(&find_as(&pool, outsider, "Wren Halloway").await);
    after.sort();
    let mut both = vec![person, record];
    both.sort();
    assert_eq!(
        after, both,
        "after unlink find_agent answers two cards again"
    );
}

/// A link is display for readers the human is NAMED to. To an outsider an
/// unnamed human is a nameless principal: the link is withheld, nothing
/// folds, and both cards read exactly as without it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unnamed_humans_link_moves_nothing_an_outsider_reads(pool: PgPool) {
    let adm = admin(&pool).await;
    let person = human(&pool, "Yara Stell").await; // profile 'group': unnamed to outsiders
    let (record, _ing, _paper) = ingested_author(&pool, "Yara Stell").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;
    let before_rec = card_as(&pool, outsider, record).await;
    let before_human = card_as(&pool, outsider, person).await;
    let before_find = ids_of(&find_as(&pool, outsider, "Yara Stell").await);

    link_as(&pool, Some(adm), record, person, "fixture")
        .await
        .expect("link");

    let rec = card_as(&pool, outsider, record).await;
    let h = card_as(&pool, outsider, person).await;
    assert!(rec.linked_to.is_none() && h.linked_identities.is_empty());
    assert_eq!(
        serde_json::to_value(&rec).unwrap(),
        serde_json::to_value(&before_rec).unwrap(),
        "the record's card is unchanged for an outsider"
    );
    assert_eq!(
        serde_json::to_value(h.counts).unwrap(),
        serde_json::to_value(before_human.counts).unwrap(),
        "the unnamed human's counts are unchanged for an outsider"
    );
    assert_eq!(
        ids_of(&find_as(&pool, outsider, "Yara Stell").await),
        before_find
    );
    // The human itself sees its link.
    assert_eq!(
        card_as(&pool, person, person).await.linked_identities.len(),
        1
    );
}

/// Migration 405: a group's author node is hidden from a non-member, so a
/// link from it to a public human is withheld from that non-member entirely,
/// not shown by id. The link is made through 371's definer directly, below
/// the repository's key arm (which refuses a group node's random key), as an
/// admin's raw SQL could.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_from_a_group_author_node_is_withheld_from_a_non_member(pool: PgPool) {
    let name = "Quillon Ashgrove";
    let adm = admin(&pool).await;
    let person = public_human(&pool, name).await;
    let (member, g) = fixture::seed_agent_with_group(&pool, "member").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "outsider").await;

    // The group's author node for `name`, as a private ingest creates it,
    // with the ingest's name-attached authorship of a paper.
    let scoped = app_pool(&pool).await;
    let mut tx = scoped
        .begin_as(&viewer(&pool, member).await)
        .await
        .expect("stamped tx");
    let (_, key) = epigraph_crypto::did_key::did_key_for_author(None, name);
    let node = epigraph_db::AgentRepository::create_group_author_conn(&mut tx, g, &key, name)
        .await
        .expect("the group's author node");
    tx.commit().await.expect("commit");
    let p = paper(&pool, &format!("10.9999/ail405.{}", Uuid::new_v4())).await;
    ingest_edge(
        &pool,
        member,
        (node, "agent"),
        (p, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;

    let mut tx = scoped
        .begin_as(&viewer(&pool, adm).await)
        .await
        .expect("stamped tx");
    sqlx::query("SELECT link_id FROM public.epigraph_link_agent_identity($1, $2, $3)")
        .bind(node)
        .bind(person)
        .bind("fixture")
        .fetch_one(&mut *tx)
        .await
        .expect("CALIBRATION: 371's definer admits a group author node");
    tx.commit().await.expect("commit");

    let linked = |c: epigraph_db::AgentCard| -> Vec<Uuid> {
        c.linked_identities.iter().map(|l| l.agent_id).collect()
    };
    assert_eq!(
        linked(card_as(&pool, member, person).await),
        vec![node],
        "CALIBRATION: the group's member, who reads the node, sees the link"
    );
    assert_eq!(
        linked(card_as(&pool, outsider, person).await),
        Vec::<Uuid>::new(),
        "a non-member must not learn the id of a group's hidden author node"
    );
}
