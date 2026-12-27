//! Migration 516 (backlog 34864fb5): taking back a publication or a share hides
//! the author names it had shown, unless something else still names them to that
//! audience.
//!
//! The acts run on the application role, stamped as the person. All names, keys
//! and ORCIDs are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const ORCID: &str = "0000-0002-1825-0097";

// ===========================================================================
// Harness (author_widening_476.rs's)
// ===========================================================================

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

/// An edge with `properties`, written as the document ingest writes it (its
/// markers admitted), its tenancy stamped by the insert trigger.
async fn edge(
    pool: &PgPool,
    src: (Uuid, &str),
    tgt: (Uuid, &str),
    relationship: &str,
    properties: Value,
) -> Uuid {
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(
        "SELECT set_config('epigraph.ingest_written_edge', 'on', true), \
                set_config('epigraph.ingest_record_edge', 'on', true), \
                set_config('epigraph.ingest_authorship_edge', 'on', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("declare the ingest");
    let id = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .bind(properties)
    .fetch_one(&mut *tx)
    .await
    .expect("edge");
    tx.commit().await.expect("commit");
    id
}

/// An ingest's author node: `scope`'s own, or a public one.
async fn node(pool: &PgPool, scope: Option<Uuid>, name: &str, key: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, scoped_name_key) \
         VALUES (sha256(gen_random_uuid()::text::bytea), $1, 'seed-derived', $2, \
                 CASE WHEN $2::uuid IS NULL THEN NULL ELSE sha256($3::bytea) END) RETURNING id",
    )
    .bind(name)
    .bind(scope)
    .bind(key.as_bytes())
    .fetch_one(pool)
    .await
    .expect("author node")
}

async fn authored(
    pool: &PgPool,
    node: Uuid,
    paper: Uuid,
    by: Uuid,
    orcid: Option<&str>,
    name: &str,
) -> Uuid {
    let marker = orcid.map_or_else(
        || json!({"tool": "test", "by": by, "author_name": name.to_lowercase().replace(' ', "_")}),
        |o| json!({"tool": "test", "by": by, "author_orcid": o, "author_spelling": name}),
    );
    edge(
        pool,
        (node, "agent"),
        (paper, "paper"),
        "authored",
        json!({ "ingest_written": marker, "position": 0 }),
    )
    .await
}

/// One private document of `group`: a paper and a claim.
struct Doc {
    paper: Uuid,
    claim: Uuid,
}

async fn doc_by(
    pool: &PgPool,
    who: Uuid,
    group: Uuid,
    tag: &str,
    node_id: Uuid,
    orcid: Option<&str>,
    name: &str,
) -> Doc {
    let paper_id = paper(pool, &format!("10.5555/{tag}"), "group", group).await;
    let claim = fixture::seed_group_claim(pool, who, group, &format!("finding {tag}")).await;
    edge(
        pool,
        (paper_id, "paper"),
        (claim, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    authored(pool, node_id, paper_id, who, orcid, name).await;
    edge(
        pool,
        (node_id, "agent"),
        (claim, "claim"),
        "asserts",
        json!({"ingest_written": {"tool": "test", "by": who}}),
    )
    .await;
    edge(
        pool,
        (paper_id, "paper"),
        (claim, "claim"),
        "ingested_claim",
        json!({"ingested_by": who, "created_claim": true, "ingest_authors": [node_id],
               "ingest_written": {"tool": "test", "by": who}}),
    )
    .await;
    Doc {
        paper: paper_id,
        claim,
    }
}

/// A public author node listed on a public paper of its own.
async fn public_author(pool: &PgPool, tag: &str, orcid: Option<&str>, name: &str) -> Uuid {
    let (by, group) = fixture::seed_agent_with_group(pool, tag).await;
    let p = paper(pool, &format!("10.5555/{tag}"), "public", group).await;
    let n = node(pool, None, name, "").await;
    authored(pool, n, p, by, orcid, name).await;
    n
}

/// `group`'s own node for an organization, as the provenance route makes it.
async fn organization(pool: &PgPool, group: Option<Uuid>, name: &str) -> Uuid {
    let id = node(pool, group, &format!("org:{name}"), &format!("org {name}")).await;
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("label");
    id
}

/// What the provenance route writes for one author of `claim`: both credit
/// edges and, with `org`, the affiliation, whose id is returned. A group's own
/// record, which that route does not make, also gets the ingest's `asserts`: an
/// act takes along who asserts its claims.
async fn credited(pool: &PgPool, author: Uuid, claim: Uuid, org: Option<Uuid>) -> Option<Uuid> {
    let (a, c) = ((author, "agent"), (claim, "claim"));
    edge(pool, c, a, "ATTRIBUTED_TO", json!({"role": "author"})).await;
    edge(pool, a, c, "AUTHORED", json!({"prov": "authored"})).await;
    if scope_of(pool, author).await.is_some() {
        edge(pool, a, c, "asserts", json!({})).await;
    }
    match org {
        Some(o) => Some(
            edge(
                pool,
                a,
                (o, "agent"),
                "AFFILIATED_WITH",
                json!({"prov": "affiliation"}),
            )
            .await,
        ),
        None => None,
    }
}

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

async fn stamp(conn: &mut sqlx::PgConnection, pool: &PgPool, agent: Uuid) {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    set_gucs(conn, &groups, &writable, &agent.to_string()).await;
}

/// Every column of the agent row but `updated_at`.
async fn agent_row(pool: &PgPool, id: Uuid) -> Value {
    sqlx::query_scalar("SELECT to_jsonb(a) - 'updated_at' FROM agents a WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("agent row")
}

/// Every column of every edge at `ids`, by edge id.
async fn edges_at(pool: &PgPool, ids: &[Uuid]) -> Value {
    sqlx::query_scalar(
        "SELECT COALESCE(jsonb_object_agg(e.id::text, to_jsonb(e)), '{}'::jsonb) FROM edges e \
          WHERE (source_type = 'agent' AND source_id = ANY($1)) \
             OR (target_type = 'agent' AND target_id = ANY($1))",
    )
    .bind(ids)
    .fetch_one(pool)
    .await
    .expect("edges")
}

async fn scope_of(pool: &PgPool, id: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("scope")
}

/// Which of `ids` in `table` an application session reading `groups` sees.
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

async fn live_merge(pool: &PgPool, merged: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM agent_merges WHERE merged_agent_id = $1 AND reverted_at IS NULL",
    )
    .bind(merged)
    .fetch_one(pool)
    .await
    .expect("a live merge")
}

async fn revert(pool: &PgPool, merge: Uuid) -> Result<Value, String> {
    sqlx::query_scalar("SELECT public.epigraph_revert_agent_merge($1, 'not the same person')")
        .bind(merge)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("{e:?}"))
}

async fn merge_named(pool: &PgPool, canonical: Uuid, duplicate: Uuid) -> Result<Uuid, String> {
    sqlx::query_scalar("SELECT public.epigraph_merge_authors($1, $2, 'one author')")
        .bind(canonical)
        .bind(duplicate)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("{e:?}"))
}

async fn kept_distinct(pool: &PgPool, a: Uuid, b: Uuid) -> bool {
    sqlx::query_scalar("SELECT public.epigraph_agents_kept_distinct($1, $2)")
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await
        .expect("kept distinct")
}

async fn events(pool: &PgPool, event_type: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = $1 ORDER BY created_at",
    )
    .bind(event_type)
    .fetch_all(pool)
    .await
    .expect("events")
}

async fn team_of(pool: &PgPool, agent: Uuid) -> Uuid {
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
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(id)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed membership");
    id
}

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

/// A private document of `group` with two claims: publicizing the one returned
/// leaves the document private.
async fn partly(
    pool: &PgPool,
    who: Uuid,
    group: Uuid,
    tag: &str,
    node_id: Uuid,
    orcid: Option<&str>,
) -> Doc {
    let d = doc_by(pool, who, group, tag, node_id, orcid, "Ada Invented").await;
    let still = fixture::seed_group_claim(pool, who, group, &format!("private in {tag}")).await;
    edge(
        pool,
        (d.paper, "paper"),
        (still, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    d
}

/// Which act, or its take-back.
#[derive(Clone, Copy)]
enum Act {
    Publicize,
    Share(Uuid),
    TakeBack(&'static str),
}

/// `agent` runs `act` over `claims` on the application role, `rehearse`d or
/// committed; the act's author report, or the database's refusal.
async fn run(
    pool: &PgPool,
    agent: Uuid,
    claims: &[Uuid],
    act: Act,
    rehearse: bool,
) -> Result<Value, String> {
    let (p, ids) = (pool.clone(), claims.to_vec());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let (sql, team, to, want, report) = match act {
            Act::Publicize => (
                "SELECT outcome FROM public.epigraph_publicize_claims($1, 'open it up') \
                  WHERE $2::uuid IS NULL AND $3::text IS NULL",
                None,
                None,
                "publicized",
                "epigraph.author_widening_report",
            ),
            Act::Share(team) => (
                "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'share it') \
                  WHERE $3::text IS NULL",
                Some(team),
                None,
                "shared",
                "epigraph.author_widening_report",
            ),
            Act::TakeBack(to) => (
                "SELECT outcome FROM public.epigraph_narrow_claims($1, $3, 'take it back') \
                  WHERE $2::uuid IS NULL",
                None,
                Some(to),
                "narrowed",
                "epigraph.author_narrowing_report",
            ),
        };
        let out: Result<Vec<String>, _> = sqlx::query_scalar(sql)
            .bind(&ids)
            .bind(team)
            .bind(to)
            .fetch_all(&mut *conn)
            .await;
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                sqlx::query("ROLLBACK")
                    .execute(&mut *conn)
                    .await
                    .expect("rollback");
                return (conn, Err(format!("{e:?}")));
            }
        };
        assert_eq!(out, vec![want; ids.len()], "every claim moved");
        let said: Option<String> =
            sqlx::query_scalar("SELECT NULLIF(current_setting($1, true), '')")
                .bind(report)
                .fetch_one(&mut *conn)
                .await
                .expect("report");
        let end = if rehearse { "ROLLBACK" } else { "COMMIT" };
        sqlx::query(end).execute(&mut *conn).await.expect("end");
        let said = said.map_or(json!([]), |r| serde_json::from_str(&r).expect("json"));
        (conn, Ok(said))
    })
    .await
}

async fn done(pool: &PgPool, agent: Uuid, claims: &[Uuid], act: Act) -> Value {
    run(pool, agent, claims, act, false).await.expect("the act")
}

/// Publicize, or share with `team`.
fn out_to(team: Option<Uuid>) -> Act {
    team.map_or(Act::Publicize, Act::Share)
}

/// Take that back.
fn back(team: Option<Uuid>) -> Act {
    Act::TakeBack(if team.is_some() { "private" } else { "group" })
}

/// `(outcome, why)` of `id` in a report, or `None` when it is not in it.
fn told(report: &Value, id: Uuid) -> Option<(String, Option<String>)> {
    let rows = report.as_array().expect("array");
    let r = rows.iter().find(|r| r["agent_id"] == id.to_string())?;
    Some((
        r["outcome"].as_str().expect("outcome").to_string(),
        r["why"].as_str().map(str::to_string),
    ))
}

fn hidden() -> Option<(String, Option<String>)> {
    Some(("hidden".into(), None))
}

fn kept(why: &str) -> Option<(String, Option<String>)> {
    Some(("kept".into(), Some(why.into())))
}

// ===========================================================================
// 1. A publication
// ===========================================================================

/// The author's record, its edges and the key its group's ingest finds it by are
/// what they were before the claim was published. Mutation: drop the key from
/// `epigraph_agent_scope_left`'s row and the record is no longer equal.
#[sqlx::test(migrations = "../../migrations")]
async fn taking_back_a_publication_restores_the_author_record(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-pub").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-pub-doc", n, Some(ORCID)).await;
    let (row, edges) = (agent_row(&pool, n).await, edges_at(&pool, &[n]).await);

    done(&pool, a, &[d.claim], Act::Publicize).await;
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 1, "CALIBRATION");

    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 0, "a stranger");
    assert_eq!(reads(&pool, &[ga], "agents", &[n]).await, 1, "its group");
    assert_eq!(agent_row(&pool, n).await, row);
    assert_eq!(edges_at(&pool, &[n]).await, edges);

    let e = events(&pool, "author.narrowed").await;
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["authors"], r);
    assert_eq!(e[0]["claim_ids"], json!([d.claim]));

    // And the whole round again.
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(agent_row(&pool, n).await, row);
}

/// While another published claim of the group names the author it stays; taking
/// that one back too hides it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_of_another_public_claim_stays_until_that_goes_too(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-two").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let one = partly(&pool, a, ga, "tb-two-1", n, Some(ORCID)).await;
    let two = partly(&pool, a, ga, "tb-two-2", n, Some(ORCID)).await;
    done(&pool, a, &[one.claim, two.claim], Act::Publicize).await;

    let r = done(&pool, a, &[one.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 1);

    let r = done(&pool, a, &[two.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 0);
}

/// What else may name an author of a taken-back claim: the document, when it was
/// published with its claims, and another group's public claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_named_by_a_public_document_or_another_group_stays(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-named").await;
    let whole = node(&pool, Some(ga), "Ada Invented", "whole").await;
    let d = doc_by(&pool, a, ga, "tb-named-d", whole, None, "Ada Invented").await;
    let n = node(&pool, Some(ga), "Bo Invented", "part").await;
    let e = partly(&pool, a, ga, "tb-named-e", n, None).await;
    done(&pool, a, &[d.claim, e.claim], Act::Publicize).await;
    assert_eq!(reads(&pool, &[], "papers", &[d.paper]).await, 1);

    let (b, _) = fixture::seed_agent_with_group(&pool, "tb-named-b").await;
    let theirs = fixture::seed_public_claim(&pool, b, "another group's").await;
    credited(&pool, n, theirs, None).await;

    let r = done(&pool, a, &[d.claim, e.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, whole), kept("still_named"), "{r}");
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[whole, n]).await, 2);
}

/// A record no act of the group opened is not the group's to hide, and is not
/// reported: one that was public from the start, and another group's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_the_group_did_not_open_is_left_alone(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-own").await;
    let open = node(&pool, None, "Ada Invented", "").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "names a public author").await;
    credited(&pool, open, claim, None).await;

    let (b, gb) = fixture::seed_human_operator(&pool, "tb-own-b").await;
    let theirs = node(&pool, Some(gb), "Bo Invented", "bo").await;
    let d = partly(&pool, b, gb, "tb-own-doc", theirs, None).await;
    done(&pool, b, &[d.claim], Act::Publicize).await;
    credited(&pool, theirs, claim, None).await;
    done(&pool, a, &[claim], Act::Publicize).await;
    // Only `claim` names either from here on.
    done(&pool, b, &[d.claim], Act::TakeBack("group")).await;

    let r = done(&pool, a, &[claim], Act::TakeBack("group")).await;
    assert_eq!(r, json!([]));
    assert_eq!(reads(&pool, &[], "agents", &[open, theirs]).await, 2);
    assert_eq!(events(&pool, "author.narrowed").await.len(), 1, "b's own");
}

/// The rehearsal says what would be hidden and leaves nothing behind.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rehearsal_names_the_authors_and_changes_nothing(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-dry").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-dry-doc", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let row = agent_row(&pool, n).await;

    let r = run(&pool, a, &[d.claim], Act::TakeBack("group"), true)
        .await
        .expect("rehearse");
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(agent_row(&pool, n).await, row);
    assert_eq!(reads(&pool, &[], "claims", &[d.claim]).await, 1);
    assert_eq!(events(&pool, "author.narrowed").await.len(), 0);
}

// ===========================================================================
// 2. A share
// ===========================================================================

/// The team no longer reads the author of a claim that is taken back from it.
#[sqlx::test(migrations = "../../migrations")]
async fn taking_back_a_share_restores_the_author_record(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-share").await;
    let team = team_of(&pool, a).await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "shared").await;
    credited(&pool, n, claim, None).await;
    let (row, edges) = (agent_row(&pool, n).await, edges_at(&pool, &[n]).await);

    done(&pool, a, &[claim], Act::Share(team)).await;
    assert_eq!(scope_of(&pool, n).await, Some(team), "CALIBRATION");
    let r = done(&pool, a, &[claim], Act::TakeBack("private")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(reads(&pool, &[team], "agents", &[n]).await, 0, "the team");
    assert_eq!(agent_row(&pool, n).await, row);
    assert_eq!(edges_at(&pool, &[n]).await, edges);
}

/// While the team's own work names the author, or another shared claim does, the
/// team keeps it. Mutation: drop the count of the share's branch.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_the_team_names_elsewhere_stays_with_it(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-team").await;
    let team = team_of(&pool, a).await;
    let mut shared = Vec::new();
    for name in ["Ada Invented", "Bo Invented"] {
        let n = node(&pool, Some(ga), name, name).await;
        let claim = fixture::seed_group_claim(&pool, a, ga, &format!("shared, by {name}")).await;
        credited(&pool, n, claim, None).await;
        shared.push((n, claim));
    }
    let second = fixture::seed_group_claim(&pool, a, ga, "shared too").await;
    credited(&pool, shared[1].0, second, None).await;
    let claims = [shared[0].1, shared[1].1, second];
    done(&pool, a, &claims, Act::Share(team)).await;
    let own = fixture::seed_group_claim(&pool, a, team, "the team's own").await;
    credited(&pool, shared[0].0, own, None).await;

    let r = done(&pool, a, &claims[..2], Act::TakeBack("private")).await;
    for (n, _) in &shared {
        assert_eq!(told(&r, *n), kept("still_named"), "{r}");
        assert_eq!(scope_of(&pool, *n).await, Some(team));
        assert_eq!(reads(&pool, &[team], "agents", &[*n]).await, 1);
    }
    let r = done(&pool, a, &[second], Act::TakeBack("private")).await;
    assert_eq!(told(&r, shared[1].0), hidden(), "{r}");
}

// ===========================================================================
// 3. Organizations
// ===========================================================================

/// The author an organization test uses: the group's own record, or a person,
/// public from the start, as the provenance route credits.
async fn org_author(pool: &PgPool, group: Uuid, person: bool) -> Uuid {
    if person {
        fixture::seed_agent_with_group(pool, "tb-org-person")
            .await
            .0
    } else {
        node(pool, Some(group), "Ada Invented", "ada").await
    }
}

/// An author and its organization name each other: the affiliation the act opened
/// closes with them, and keeps neither. Mutation: ask the organization first, or
/// close only the affiliations of the author.
async fn an_author_and_its_organization_go_back(pool: PgPool, share: bool, person: bool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-org").await;
    let team = team_of(&pool, a).await;
    let to = share.then_some(team);
    let n = org_author(&pool, ga, person).await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    let link = credited(&pool, n, claim, Some(org)).await.expect("link");
    let before = (
        agent_row(&pool, n).await,
        agent_row(&pool, org).await,
        edges_at(&pool, &[n, org]).await,
    );
    let audience: Vec<Uuid> = to.into_iter().collect();
    assert_eq!(reads(&pool, &audience, "agents", &[org]).await, 0);
    done(&pool, a, &[claim], out_to(to)).await;
    assert_eq!(reads(&pool, &audience, "agents", &[n, org]).await, 2);
    assert_eq!(reads(&pool, &audience, "edges", &[link]).await, 1);

    let r = done(&pool, a, &[claim], back(to)).await;
    assert_eq!(told(&r, n), if person { None } else { hidden() }, "{r}");
    assert_eq!(told(&r, org), hidden(), "{r}");
    assert_eq!(reads(&pool, &audience, "agents", &[org]).await, 0);
    assert_eq!(reads(&pool, &audience, "edges", &[link]).await, 0);
    let after = (
        agent_row(&pool, n).await,
        agent_row(&pool, org).await,
        edges_at(&pool, &[n, org]).await,
    );
    assert_eq!(after, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_published_author_and_its_organization_go_back(pool: PgPool) {
    an_author_and_its_organization_go_back(pool, false, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_author_and_its_organization_go_back(pool: PgPool) {
    an_author_and_its_organization_go_back(pool, true, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_persons_published_organization_goes_back(pool: PgPool) {
    an_author_and_its_organization_go_back(pool, false, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_persons_shared_organization_goes_back(pool: PgPool) {
    an_author_and_its_organization_go_back(pool, true, true).await;
}

/// An organization stays while an affiliation's author is credited on other work
/// of the group this audience reads, and goes with the last of it. Mutation: drop
/// the question of `epigraph_affiliation_still_credited`.
async fn an_organization_stays_with_its_authors_other_work(
    pool: PgPool,
    share: bool,
    person: bool,
) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-okeep").await;
    let team = team_of(&pool, a).await;
    let to = share.then_some(team);
    let n = org_author(&pool, ga, person).await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    let link = credited(&pool, n, claim, Some(org)).await.expect("link");
    let other = fixture::seed_group_claim(&pool, a, ga, "another finding").await;
    credited(&pool, n, other, None).await;
    done(&pool, a, &[claim, other], out_to(to)).await;

    let r = done(&pool, a, &[claim], back(to)).await;
    if !person {
        assert_eq!(told(&r, n), kept("still_named"), "{r}");
    }
    assert_eq!(told(&r, org), kept("still_named"), "{r}");
    let audience: Vec<Uuid> = to.into_iter().collect();
    assert_eq!(reads(&pool, &audience, "agents", &[n, org]).await, 2);
    assert_eq!(reads(&pool, &audience, "edges", &[link]).await, 1);

    let r = done(&pool, a, &[other], back(to)).await;
    assert_eq!(told(&r, org), hidden(), "{r}");
    assert_eq!(reads(&pool, &audience, "agents", &[org]).await, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_published_organization_stays_with_its_authors_other_work(pool: PgPool) {
    an_organization_stays_with_its_authors_other_work(pool, false, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_organization_stays_with_its_authors_other_work(pool: PgPool) {
    an_organization_stays_with_its_authors_other_work(pool, true, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_persons_organization_stays_with_their_other_work(pool: PgPool) {
    an_organization_stays_with_its_authors_other_work(pool, false, true).await;
}

// ===========================================================================
// 4. Merges, marks and principals
// ===========================================================================

/// Two of one group's records, the second merged into the first by the act: they
/// go back as one, and undoing the merge afterwards restores the second exactly
/// and marks the pair. Mutation: a survivor in another group than its merge's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_inside_the_group_survives_and_reverts(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-merge").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-merge-1", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let m = node(&pool, Some(ga), "A. Invented", ORCID).await;
    let e = partly(&pool, a, ga, "tb-merge-2", m, Some(ORCID)).await;
    let (row, edges) = (agent_row(&pool, m).await, edges_at(&pool, &[m]).await);
    let r = done(&pool, a, &[e.claim], Act::Publicize).await;
    assert_eq!(told(&r, m).expect("m").0, "merged", "{r}");
    let merge = live_merge(&pool, m).await;

    let r = done(&pool, a, &[d.claim, e.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(told(&r, m), None, "a merged record is not asked: {r}");
    assert_eq!(scope_of(&pool, n).await, Some(ga));
    assert_eq!(live_merge(&pool, m).await, merge, "still merged");
    assert_eq!(reads(&pool, &[], "agents", &[n, m]).await, 0);

    revert(&pool, merge).await.expect("revert");
    assert_eq!(
        agent_row(&pool, m).await["scope_group_id"],
        row["scope_group_id"]
    );
    assert_eq!(edges_at(&pool, &[m]).await, edges);
    assert!(kept_distinct(&pool, n, m).await);
}

/// Another group's record was merged into this one: it stays public, or the
/// other group would lose its author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_holding_another_groups_merge_stays(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-far").await;
    let (b, gb) = fixture::seed_human_operator(&pool, "tb-far-b").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-far-1", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    // The ORCID b's act matches on is on a public document until the end of it.
    let list = paper(&pool, "10.5555/tb-far-open", "public", ga).await;
    let listed = authored(&pool, n, list, a, Some(ORCID), "Ada Invented").await;
    let m = node(&pool, Some(gb), "Ada Invented", ORCID).await;
    let e = partly(&pool, b, gb, "tb-far-2", m, Some(ORCID)).await;
    done(&pool, b, &[e.claim], Act::Publicize).await;
    let merge = live_merge(&pool, m).await;
    sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(listed)
        .execute(&pool)
        .await
        .expect("the listing goes");

    // Nothing public names it any more; b's private work still does.
    let r = done(&pool, b, &[e.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), None, "not b's record: {r}");
    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
    assert_eq!(scope_of(&pool, n).await, None);
    assert_eq!(reads(&pool, &[gb], "agents", &[n]).await, 1);

    revert(&pool, merge).await.expect("revert");
    assert_eq!(scope_of(&pool, m).await, Some(gb));
}

/// The merge alone is enough: with no edge of the other group left on the
/// record, its merged record still resolves to this one.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_merge_without_an_edge_keeps_the_record(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-bare").await;
    let (b, gb) = fixture::seed_human_operator(&pool, "tb-bare-b").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-bare-1", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let list = paper(&pool, "10.5555/tb-bare-open", "public", ga).await;
    let listed = authored(&pool, n, list, a, Some(ORCID), "Ada Invented").await;
    let m = node(&pool, Some(gb), "Ada Invented", ORCID).await;
    let e = partly(&pool, b, gb, "tb-bare-2", m, Some(ORCID)).await;
    done(&pool, b, &[e.claim], Act::Publicize).await;
    live_merge(&pool, m).await;
    done(&pool, b, &[e.claim], Act::TakeBack("group")).await;
    let gone = sqlx::query(
        "DELETE FROM edges WHERE $2 IN (source_id, target_id) \
            AND (id = $1 OR $3 IN (owner_group_id, co_owner_group_id))",
    )
    .bind(listed)
    .bind(n)
    .bind(gb)
    .execute(&pool)
    .await
    .expect("the other group's edges go")
    .rows_affected();
    assert!(gone >= 2, "CALIBRATION: {gone}");

    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
    assert_eq!(scope_of(&pool, n).await, None);
}

/// A pair kept distinct stays so over a publication and its take-back, and the
/// next publication still does not merge it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_kept_distinct_mark_outlives_a_take_back(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-mark").await;
    let s = public_author(&pool, "tb-mark-pub", Some(ORCID), "Ada Invented").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-mark-1", n, None).await;
    revert(&pool, merge_named(&pool, s, n).await.expect("merge"))
        .await
        .expect("revert");
    assert!(kept_distinct(&pool, s, n).await, "CALIBRATION");

    for _ in 0..2 {
        let r = done(&pool, a, &[d.claim], Act::Publicize).await;
        assert_ne!(told(&r, n).expect("n").0, "merged", "{r}");
        done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
        assert!(kept_distinct(&pool, s, n).await);
        assert_eq!(scope_of(&pool, n).await, Some(ga));
    }
}

/// A record that has become a person's or an agent's is no author record: it is
/// kept, with that reason.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_that_became_a_principal_stays(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-pr").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-pr-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    fixture::seed_public_claim(&pool, n, "filed by the record").await;
    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), kept("principal"), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 1);
}

// ===========================================================================
// 5. The key
// ===========================================================================

/// The group made another record with the key meanwhile: the old one goes back
/// under a key of its own and the newer one keeps the group's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_key_the_group_has_used_again_stays_with_the_newer_record(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-key").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-key-1", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let newer = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let row = agent_row(&pool, newer).await;

    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(scope_of(&pool, n).await, Some(ga));
    assert_eq!(agent_row(&pool, newer).await, row);
}

/// A record published before 516 has no kept key. Where the act's own answer says
/// which group it came from, it goes back under a key of its own.
#[sqlx::test(migrations = false)]
async fn a_record_published_before_516_goes_back(pool: PgPool) {
    migrate(&pool, &up_to(515)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-old").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-old-1", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    migrate(&pool, &up_to(516)).await;

    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 0);
    assert_eq!(scope_of(&pool, n).await, Some(ga));
}

// ===========================================================================
// 6. At the same time, and by hand
// ===========================================================================

/// An edge being written while the act runs would name the author unseen: the act
/// asks for a retry and changes nothing. Mutation: drop the lock on `edges`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_being_written_asks_for_a_retry(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-race").await;
    let n = node(&pool, Some(ga), "Ada Invented", ORCID).await;
    let d = partly(&pool, a, ga, "tb-race-1", n, Some(ORCID)).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "tb-race-b").await;
    let theirs = fixture::seed_public_claim(&pool, b, "another group's").await;

    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED')",
    )
    .bind(n)
    .bind(theirs)
    .execute(&mut *tx)
    .await
    .expect("an edge not committed yet");
    let r = run(&pool, a, &[d.claim], Act::TakeBack("group"), false).await;
    tx.commit().await.expect("commit");
    let e = r.expect_err("the act does not run past the edge");
    assert!(e.contains("AGM12") && e.contains("40001"), "{e}");
    assert_eq!(
        reads(&pool, &[], "claims", &[d.claim]).await,
        1,
        "unchanged"
    );

    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
}

/// The three audit types are the acts' own: an application session appends none
/// of them, so it cannot name a group or a key for a record to go back to.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_writes_none_of_the_acts_rows(pool: PgPool) {
    let (a, _) = fixture::seed_human_operator(&pool, "tb-forge").await;
    let p = pool.clone();
    fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, a).await;
        for (kind, refused) in [
            ("author.scope_left", true),
            ("Author.Widened ", true),
            ("author.narrowed", true),
            ("auth.success", false),
        ] {
            let r = sqlx::query(
                "INSERT INTO security_events (event_type, agent_id, success, details) \
                 VALUES ($1, $2, true, '{}')",
            )
            .bind(kind)
            .bind(a)
            .execute(&mut *conn)
            .await;
            assert_eq!(r.is_err(), refused, "{kind}: {r:?}");
        }
        (conn, ())
    })
    .await;
}

// ===========================================================================
// 7. docs/runbooks/516-undo.sql
// ===========================================================================

/// The undo returns the catalog to what it was below 516, 455's body byte for
/// byte; a second run changes nothing, and the migration applies again over it.
#[sqlx::test(migrations = false)]
async fn the_516_undo_returns_the_catalog_below_516(pool: PgPool) {
    migrate(&pool, &up_to(515)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(516)).await;
    let at = catalog(&pool).await;
    assert_ne!(at, before, "CALIBRATION: 516 is applied");
    let undo = repo_file("docs/runbooks/516-undo.sql");
    for turn in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {turn} run applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {turn} run"
        );
    }
    let redo = repo_file("migrations/516_take_back_hides_authors.sql");
    sqlx::raw_sql(&redo).execute(&pool).await.expect("redo");
    assert_eq!(catalog(&pool).await, at);
}

/// 476's undo drops what 516's narrowing calls, so it refuses while 516 is in
/// place and says which undo comes first.
#[sqlx::test(migrations = false)]
async fn the_476_undo_refuses_while_516_is_in_place(pool: PgPool) {
    migrate(&pool, &up_to(516)).await;
    let before = catalog(&pool).await;
    let undo = repo_file("docs/runbooks/476-undo.sql");
    let mut conn = pool.acquire().await.expect("conn");
    let e = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("refused");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    drop(conn);
    assert!(format!("{e:?}").contains("516-undo.sql"), "{e:?}");
    assert_eq!(catalog(&pool).await, before);
}
