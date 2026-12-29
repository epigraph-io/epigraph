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
    sqlx::query_scalar("SELECT public.epigraph_revert_agent_merge($1, 'different_people')")
        .bind(merge)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("{e:?}"))
}

async fn merge_named(pool: &PgPool, canonical: Uuid, duplicate: Uuid) -> Result<Uuid, String> {
    sqlx::query_scalar("SELECT public.epigraph_merge_authors($1, $2, 'author_confirmed')")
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

/// `agent` may publish what the `team` owns.
async fn administers(pool: &PgPool, agent: Uuid, team: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET role = 'admin' WHERE agent_id = $1 AND group_id = $2",
    )
    .bind(agent)
    .bind(team)
    .execute(pool)
    .await
    .expect("admin");
    assert_eq!(n.rows_affected(), 1);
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
        // As `ClaimRepository::narrow_conn` says which it is.
        sqlx::query("SELECT set_config('epigraph.narrowing_rehearsal', $1, true)")
            .bind(if rehearse { "on" } else { "off" })
            .execute(&mut *conn)
            .await
            .expect("rehearsal or act");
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

/// What else may name an author of a taken-back claim: the document, while somebody
/// else's citation keeps it public (570), and another group's public claim.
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
    let (citing, cited) = ((theirs, "claim"), (d.paper, "paper"));
    edge(&pool, citing, cited, "cites", json!({})).await;

    let r = done(&pool, a, &[d.claim, e.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, whole), kept("still_named"), "{r}");
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[whole, n]).await, 2);
}

/// Somebody listed only on the document that went public with the claims goes back
/// with it (570), and so does that person's organization; while a citation keeps the
/// document there they stay readable with it. The answer says so either way. An
/// author who was public from the start is not in it. Mutation: drop the arm that
/// reads the documents.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_only_on_the_document_is_in_the_answer(pool: PgPool) {
    for (share, cited) in [(false, false), (false, true), (true, false), (true, true)] {
        let tag = format!("tb-listed-{share}-{cited}");
        let (a, ga) = fixture::seed_human_operator(&pool, &tag).await;
        let to = if share {
            Some(team_of(&pool, a).await)
        } else {
            None
        };
        let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
        let listed = node(&pool, Some(ga), "Bo Invented", "bo").await;
        let org = organization(&pool, Some(ga), &format!("wexcombe_{share}_{cited}")).await;
        let open = node(&pool, None, "Cy Invented", "").await;
        let d = doc_by(&pool, a, ga, &tag, n, None, "Ada Invented").await;
        authored(&pool, listed, d.paper, a, None, "Bo Invented").await;
        authored(&pool, open, d.paper, a, None, "Cy Invented").await;
        let (l, o) = ((listed, "agent"), (org, "agent"));
        edge(&pool, l, o, "AFFILIATED_WITH", json!({})).await;
        done(&pool, a, &[d.claim], out_to(to)).await;
        let audience: Vec<Uuid> = to.into_iter().collect();
        assert_eq!(
            reads(&pool, &audience, "agents", &[n, listed, org]).await,
            3,
            "CALIBRATION"
        );
        if cited {
            let (b, _) = fixture::seed_agent_with_group(&pool, &format!("{tag}-b")).await;
            let theirs = fixture::seed_public_claim(&pool, b, &format!("{tag} cites it")).await;
            let (from, onto) = ((theirs, "claim"), (d.paper, "paper"));
            edge(&pool, from, onto, "cites", json!({})).await;
        }

        let r = done(&pool, a, &[d.claim], back(to)).await;
        let (want, still) = if cited {
            (kept("still_named"), 3)
        } else {
            (hidden(), 0)
        };
        for id in [n, listed, org] {
            assert_eq!(told(&r, id), want, "{tag}: {r}");
        }
        assert_eq!(told(&r, open), None, "{r}");
        assert_eq!(r.as_array().expect("array").len(), 3, "{r}");
        assert_eq!(
            reads(&pool, &audience, "agents", &[n, listed, org]).await,
            still,
            "{tag}"
        );
        assert_eq!(
            reads(&pool, &audience, "papers", &[d.paper]).await,
            i64::from(cited),
            "{tag}: the document"
        );
    }
}

/// An edge declared private to another group too names the record outside its own;
/// one declared to its group alone goes back with it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_declared_to_another_group_keeps_the_record(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-decl").await;
    let (_, go) = fixture::seed_agent_with_group(&pool, "tb-decl-o").await;
    let mine = fixture::seed_group_claim(&pool, a, ga, "private").await;
    let mut nodes = Vec::new();
    let mut claims = Vec::new();
    for (i, with) in [Some(go), None].into_iter().enumerate() {
        let n = node(
            &pool,
            Some(ga),
            &format!("Ada{i} Invented"),
            &format!("k{i}"),
        )
        .await;
        claims.push(
            partly(&pool, a, ga, &format!("tb-decl-{i}"), n, None)
                .await
                .claim,
        );
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                visibility, owner_group_id, co_owner_group_id) \
             VALUES ($1, 'agent', $2, 'claim', 'reviewed', 'group', $3, $4)",
        )
        .bind(n)
        .bind(mine)
        .bind(ga)
        .bind(with)
        .execute(&pool)
        .await
        .expect("declared edge");
        nodes.push(n);
    }
    done(&pool, a, &claims, Act::Publicize).await;
    assert_eq!(reads(&pool, &[], "agents", &nodes).await, 2, "CALIBRATION");
    let r = done(&pool, a, &claims, Act::TakeBack("group")).await;
    assert_eq!(told(&r, nodes[0]), kept("still_named"), "{r}");
    assert_eq!(told(&r, nodes[1]), hidden(), "{r}");
}

/// An author credited on a claim by `attributed_to` alone is that claim's author
/// too. Mutation: read only the credits that start at the author.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_credited_by_attribution_alone_goes_back(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-attr").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-attr-1", n, None).await;
    let other = fixture::seed_group_claim(&pool, a, ga, "attributed").await;
    let (o, author) = ((other, "claim"), (n, "agent"));
    edge(&pool, o, author, "ATTRIBUTED_TO", json!({"role": "author"})).await;
    done(&pool, a, &[d.claim, other], Act::Publicize).await;

    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), kept("still_named"), "{r}");
    let r = done(&pool, a, &[other], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[n]).await, 0);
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

/// Published and taken back, then shared, published, and taken back one step at a
/// time, twice: each step
/// returns the author and the organization to what they were before it. Mutations:
/// take the oldest move, or do not ask which audience the record is with.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_then_a_publication_go_back_one_step_at_a_time(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-steps").await;
    let team = team_of(&pool, a).await;
    administers(&pool, a, team).await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "in steps").await;
    credited(&pool, n, claim, Some(org)).await;
    let state = || async {
        (
            agent_row(&pool, n).await,
            agent_row(&pool, org).await,
            edges_at(&pool, &[n, org]).await,
        )
    };
    let home = state().await;
    for round in 0..2 {
        done(&pool, a, &[claim], Act::Publicize).await;
        done(&pool, a, &[claim], Act::TakeBack("group")).await;
        assert_eq!(state().await, home, "round {round}: straight back");
        done(&pool, a, &[claim], Act::Share(team)).await;
        let shared = state().await;
        done(&pool, a, &[claim], Act::Publicize).await;
        assert_eq!(reads(&pool, &[], "agents", &[n, org]).await, 2);
        done(&pool, a, &[claim], Act::TakeBack("group")).await;
        assert_eq!(state().await, shared, "round {round}: with the team");
        done(&pool, a, &[claim], Act::TakeBack("private")).await;
        assert_eq!(state().await, home, "round {round}: at home");
    }
}

/// A record that is with another audience than the claims leave is not moved: this
/// one was public once and is the team's now, while the claim taken back was public. Mutation:
/// do not ask which audience the record is with.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_with_another_audience_is_left_alone(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-aud").await;
    let team = team_of(&pool, a).await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let shared = fixture::seed_group_claim(&pool, a, ga, "shared").await;
    credited(&pool, n, shared, None).await;
    done(&pool, a, &[shared], Act::Publicize).await;
    done(&pool, a, &[shared], Act::TakeBack("group")).await;
    done(&pool, a, &[shared], Act::Share(team)).await;
    let public = fixture::seed_group_claim(&pool, a, ga, "public").await;
    done(&pool, a, &[public], Act::Publicize).await;
    credited(&pool, n, public, None).await;

    let r = done(&pool, a, &[public], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), None, "{r}");
    assert_eq!(scope_of(&pool, n).await, Some(team));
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

/// A credit that has ended keeps no organization. Mutation: count it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ended_credit_does_not_keep_the_organization(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-ended").await;
    let n = org_author(&pool, ga, true).await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    credited(&pool, n, claim, Some(org)).await;
    let other = fixture::seed_group_claim(&pool, a, ga, "retracted credit").await;
    credited(&pool, n, other, None).await;
    done(&pool, a, &[claim, other], Act::Publicize).await;
    let ended = sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 second' \
          WHERE $1 IN (source_id, target_id) AND $2 IN (source_id, target_id)",
    )
    .bind(n)
    .bind(other)
    .execute(&pool)
    .await
    .expect("the credits end")
    .rows_affected();
    assert_eq!(ended, 2, "CALIBRATION");

    let r = done(&pool, a, &[claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, org), hidden(), "{r}");
    assert_eq!(reads(&pool, &[], "agents", &[org]).await, 0);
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

/// A record that is itself merged away is not asked, even when a claim credits it
/// again since: undoing its merge must find it where the merge left it. Mutation:
/// drop the exclusion.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_away_record_credited_since_is_not_moved(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-late").await;
    let team = team_of(&pool, a).await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    credited(&pool, n, claim, None).await;
    done(&pool, a, &[claim], Act::Share(team)).await;
    let s = public_author(&pool, "tb-late-pub", None, "Ada Invented").await;
    let merge = merge_named(&pool, s, n).await.expect("merge");
    edge(&pool, (n, "agent"), (claim, "claim"), "asserts", json!({})).await;
    assert_eq!(scope_of(&pool, n).await, Some(team), "CALIBRATION");
    let row = agent_row(&pool, n).await;

    let r = done(&pool, a, &[claim], Act::TakeBack("private")).await;
    assert_eq!(told(&r, n), None, "{r}");
    assert_eq!(agent_row(&pool, n).await, row);
    revert(&pool, merge).await.expect("revert");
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

/// An audit row appended by an application session, dated `days` from now.
async fn appended(pool: &PgPool, agent: Uuid, event_type: &str, details: Value, days: i32) {
    let (p, event_type) = (pool.clone(), event_type.to_string());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        sqlx::query(
            "INSERT INTO security_events (event_type, success, details, created_at) \
             VALUES ($1, true, $2, now() + make_interval(days => $3))",
        )
        .bind(event_type)
        .bind(details)
        .bind(days)
        .execute(&mut *conn)
        .await
        .expect("077 lets a session append it");
        (conn, ())
    })
    .await;
}

fn left_row(node: Uuid, group: Uuid, key: &str) -> Value {
    json!({"node": node, "from_group_id": group, "to_group_id": null, "scoped_name_key": key})
}

fn widened_row(node: Uuid, group: Uuid, edges: &[Uuid]) -> Value {
    json!({
        "from_group_ids": [group], "to_group_id": null,
        "authors": [{"agent_id": node, "outcome": "widened", "edges_opened": edges}],
    })
}

/// Rows of the acts' types that were there before 516's policy take nothing back,
/// whatever date they carry, and neither does an act of that time: every record
/// stays where it is and none is in the answer. Mutations: do not ask the date; do
/// not ask which rows were there with a later one.
#[sqlx::test(migrations = false)]
async fn rows_from_before_516_take_nothing_back(pool: PgPool) {
    migrate(&pool, &up_to(515)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-before").await;
    let opened = node(&pool, Some(ga), "Eve Invented", "eve").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    credited(&pool, opened, claim, None).await;
    done(&pool, a, &[claim], Act::Publicize).await;
    let mut nodes = vec![opened];
    for (i, (scope_left, days)) in [(true, 0), (true, 1), (false, 0), (false, 1)]
        .into_iter()
        .enumerate()
    {
        let (tag, name) = (format!("tb-before-{i}"), format!("Ada{i} Invented"));
        let n = public_author(&pool, &tag, None, &name).await;
        credited(&pool, n, claim, None).await;
        if scope_left {
            appended(
                &pool,
                a,
                "author.scope_left",
                left_row(n, ga, &"ab".repeat(32)),
                days,
            )
            .await;
        } else {
            appended(&pool, a, "author.widened", widened_row(n, ga, &[]), days).await;
        }
        nodes.push(n);
    }
    migrate(&pool, &up_to(516)).await;

    let r = done(&pool, a, &[claim], Act::TakeBack("group")).await;
    for n in nodes {
        assert_eq!(told(&r, n), None, "{r}");
        assert_eq!(scope_of(&pool, n).await, None);
    }
}

/// The same for the affiliations an act's row says it opened. The function is asked
/// by itself: no answer of an act shows this alone. Mutations: as above.
#[sqlx::test(migrations = false)]
async fn affiliations_are_not_taken_from_rows_before_516(pool: PgPool) {
    migrate(&pool, &up_to(515)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-links").await;
    let n = public_author(&pool, "tb-links-pub", None, "Ada Invented").await;
    let claim = fixture::seed_public_claim(&pool, a, "a finding").await;
    let mut links = Vec::new();
    for (name, days) in [("wexcombe_institute", 0), ("wexcombe_college", 1)] {
        let org = organization(&pool, None, name).await;
        let link = credited(&pool, n, claim, Some(org)).await.expect("link");
        appended(
            &pool,
            a,
            "author.widened",
            widened_row(n, ga, &[link]),
            days,
        )
        .await;
        links.push(link);
    }
    migrate(&pool, &up_to(516)).await;
    let opened = || async {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT edge_id FROM public.epigraph_author_opened_affiliations($1, $2)",
        )
        .bind(vec![n])
        .bind(vec![ga])
        .fetch_all(&pool)
        .await
        .expect("opened")
    };
    assert_eq!(opened().await, Vec::<Uuid>::new());
    by_hand(&pool, "author.widened", widened_row(n, ga, &links[..1])).await;
    assert_eq!(opened().await, links[..1], "CALIBRATION: written since");
}

/// An audit row the owner of the database writes.
async fn by_hand(pool: &PgPool, event_type: &str, details: Value) {
    sqlx::query("INSERT INTO security_events (event_type, success, details) VALUES ($1, true, $2)")
        .bind(event_type)
        .bind(details)
        .execute(pool)
        .await
        .expect("by hand");
}

/// Rows of another shape than the acts write are skipped, from before 516 and since:
/// the author, the organization and their link still go back, the author under a key
/// of its own when the newest row has none that could be one. Mutations: expand
/// `authors`, or `edges_opened`, or decode the key, without looking at it.
#[sqlx::test(migrations = false)]
async fn a_row_of_another_shape_breaks_no_take_back(pool: PgPool) {
    migrate(&pool, &up_to(515)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-shape").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    let link = credited(&pool, n, claim, Some(org)).await.expect("link");
    let shapes = [
        (
            "author.widened",
            json!({"to_group_id": null, "authors": "none"}),
        ),
        ("author.widened", json!({"authors": {"edges_opened": 1}})),
        (
            "author.widened",
            json!({"authors": [7, {"edges_opened": {"a": 1}}, null]}),
        ),
        ("author.widened", json!(["authors"])),
        ("author.scope_left", json!("node")),
        ("author.scope_left", left_row(n, ga, "zz")),
    ];
    for (event_type, details) in &shapes {
        for days in [0, 1] {
            appended(&pool, a, event_type, details.clone(), days).await;
        }
    }
    migrate(&pool, &up_to(516)).await;
    done(&pool, a, &[claim], Act::Publicize).await;
    for (event_type, details) in shapes {
        by_hand(&pool, event_type, details).await;
    }

    let r = done(&pool, a, &[claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
    assert_eq!(told(&r, org), hidden(), "{r}");
    assert_eq!(scope_of(&pool, n).await, Some(ga));
    let open: String = sqlx::query_scalar("SELECT visibility::text FROM edges WHERE id = $1")
        .bind(link)
        .fetch_one(&pool)
        .await
        .expect("link");
    assert_eq!(open, "group");
}

// ===========================================================================
// 6. At the same time, and by hand
// ===========================================================================

/// Wait until some session of this database waits for a lock on `edges`
/// (`true`) or for another transaction's row (`false`).
async fn somebody_waits(pool: &PgPool, on_edges: bool) {
    for _ in 0..1500 {
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity s ON s.pid = l.pid \
                             WHERE s.datname = current_database() AND NOT l.granted \
                               AND CASE WHEN $1 THEN l.locktype = 'relation' \
                                             AND l.relation = 'public.edges'::regclass \
                                        ELSE l.locktype = 'transactionid' END) \
                 OR (NOT $1 AND EXISTS (SELECT 1 FROM pg_stat_activity \
                                         WHERE datname = current_database() \
                                           AND wait_event = 'PgSleep'))",
        )
        .bind(on_edges)
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waits {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("nobody waits (on_edges: {on_edges})");
}

const WRITE_EDGE: &str =
    "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
     VALUES ($1, 'agent', $2, 'claim', 'reviewed')";

/// A publication of somebody unrelated that is still running, and then writes an
/// edge, does not end in a deadlock with a take-back, and neither does the
/// take-back. Mutation: lock `edges` before the epoch rows.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unrelated_publication_and_a_take_back_both_succeed(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-pubs").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-pubs-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let (b, gb) = fixture::seed_human_operator(&pool, "tb-pubs-b").await;
    let theirs = fixture::seed_group_claim(&pool, b, gb, "unrelated").await;
    let elsewhere = fixture::seed_public_claim(&pool, b, "elsewhere").await;

    let mut other = pool.acquire().await.expect("conn");
    stamp(&mut other, &pool, b).await;
    let mut tx = sqlx::Connection::begin(&mut *other).await.expect("tx");
    let out: String =
        sqlx::query_scalar("SELECT outcome FROM public.epigraph_publicize_claims($1, 'open')")
            .bind(vec![theirs])
            .fetch_one(&mut *tx)
            .await
            .expect("publicize");
    assert_eq!(out, "publicized", "CALIBRATION");
    let (p, claim) = (pool.clone(), d.claim);
    let back =
        tokio::spawn(async move { run(&p, a, &[claim], Act::TakeBack("group"), false).await });
    somebody_waits(&pool, false).await;
    sqlx::query(WRITE_EDGE)
        .bind(b)
        .bind(elsewhere)
        .execute(&mut *tx)
        .await
        .expect("the publication writes its edge");
    tx.commit().await.expect("commit");
    let r = back
        .await
        .expect("join")
        .expect("the take-back runs after it");
    assert_eq!(told(&r, n), hidden(), "{r}");
}

/// The other way round, as a merge or an operator's repair does it: an edge first
/// and the public epoch row after. It is not made to wait for the take-back, which
/// goes when it has ended. Mutation: keep the epoch rows while waiting for `edges`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_edges_then_of_an_epoch_goes_first(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-inv").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-inv-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let elsewhere = fixture::seed_public_claim(&pool, a, "elsewhere").await;

    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(WRITE_EDGE)
        .bind(a)
        .bind(elsewhere)
        .execute(&mut *tx)
        .await
        .expect("an edge");
    let (p, claim) = (pool.clone(), d.claim);
    let back =
        tokio::spawn(async move { run(&p, a, &[claim], Act::TakeBack("group"), false).await });
    somebody_waits(&pool, true).await;
    sqlx::query("SET LOCAL lock_timeout = '2500ms'")
        .execute(&mut *tx)
        .await
        .expect("before the act gives up");
    sqlx::query(
        "UPDATE readable_set_epochs SET n = n \
          WHERE owner_group_id = '00000000-0000-0000-0000-000000000000'",
    )
    .execute(&mut *tx)
    .await
    .expect("the epoch row comes free");
    tx.commit().await.expect("commit");
    let r = back
        .await
        .expect("join")
        .expect("the take-back runs after it");
    assert_eq!(told(&r, n), hidden(), "{r}");
}

/// Three people publish and take back their own claims at once: a retry (AGM12)
/// may be asked for, a deadlock never ends anybody's act, and every record is
/// what it was. Mutation: as above.
#[sqlx::test(migrations = "../../migrations")]
async fn people_who_share_nothing_do_not_deadlock(pool: PgPool) {
    let mut people = Vec::new();
    for i in 0..3 {
        let tag = format!("tb-crowd-{i}");
        let (a, ga) = fixture::seed_human_operator(&pool, &tag).await;
        let n = node(&pool, Some(ga), &format!("Ada{i} Invented"), "ada").await;
        let mut claims = Vec::new();
        for j in 0..3 {
            let d = partly(&pool, a, ga, &format!("{tag}-{j}"), n, None).await;
            claims.push(d.claim);
        }
        people.push((a, n, claims, agent_row(&pool, n).await));
    }
    let mut running = Vec::new();
    for (a, n, claims, row) in people {
        let pool = pool.clone();
        running.push(tokio::spawn(async move {
            for _ in 0..4 {
                for act in [Act::Publicize, Act::TakeBack("group")] {
                    let mut turns = 0;
                    while let Err(e) = run(&pool, a, &claims, act, false).await {
                        assert!(e.contains("AGM12"), "{e}");
                        turns += 1;
                        assert!(turns < 50, "{e}");
                    }
                }
            }
            assert_eq!(agent_row(&pool, n).await, row);
        }));
    }
    for r in running {
        r.await.expect("nobody's act was ended");
    }
}

/// A record somebody else holds is not waited for. Mutation: drop the row locks,
/// and the act waits as long as the other transaction lasts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_in_use_asks_for_a_retry_at_once(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-held").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-held-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR KEY SHARE")
        .bind(n)
        .execute(&mut *tx)
        .await
        .expect("held");
    for rehearse in [true, false] {
        let e = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            run(&pool, a, &[d.claim], Act::TakeBack("group"), rehearse),
        )
        .await
        .expect("it does not wait")
        .expect_err("held");
        assert!(e.contains("AGM12") && e.contains("40001"), "{e}");
    }
    tx.rollback().await.expect("rollback");
    let r = done(&pool, a, &[d.claim], Act::TakeBack("group")).await;
    assert_eq!(told(&r, n), hidden(), "{r}");
}

/// A credit that is being written when the act starts is waited for, and what it
/// names is in the act's answer (545 locks before 516 first reads). Mutation: leave
/// the table lock out of 545's turn.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_credited_while_the_act_waited_is_in_its_answer(pool: PgPool) {
    let (a, nodes, claims) = two_published_authors(&pool, "tb-new").await;
    let mut tx = pool.begin().await.expect("tx");
    credit(&mut tx, nodes[1], claims[0]).await;
    let (p, claim) = (pool.clone(), claims[0]);
    let back =
        tokio::spawn(async move { run(&p, a, &[claim], Act::TakeBack("group"), false).await });
    somebody_waits(&pool, true).await;
    tx.commit().await.expect("commit");
    let r = back.await.expect("join").expect("the act goes through");
    assert_eq!(told(&r, nodes[0]), hidden(), "{r}");
    assert_eq!(told(&r, nodes[1]), kept("still_named"), "{r}");
    let r = done(&pool, a, &[claims[1]], Act::TakeBack("group")).await;
    assert_eq!(told(&r, nodes[1]), hidden(), "{r}");
}

/// A record that comes into the act between 516's first reading and its lock was
/// not locked: a retry, whose answer has it. The act finds no record at first,
/// waits for a credit to its claim, and then for the writer that gives the credited
/// author an affiliation. Mutation: do not compare.
#[sqlx::test(migrations = "../../migrations")]
async fn an_affiliation_written_while_the_act_waited_asks_for_a_retry(pool: PgPool) {
    let (a, nodes, claims) = two_published_authors(&pool, "tb-late").await;
    sqlx::query("DELETE FROM edges WHERE source_id = $1")
        .bind(nodes[0])
        .execute(&pool)
        .await
        .expect("credited nowhere");

    let mut credits = pool.begin().await.expect("tx");
    credit(&mut credits, nodes[0], claims[0]).await;
    let (p, claim) = (pool.clone(), claims[0]);
    let back =
        tokio::spawn(async move { run(&p, a, &[claim], Act::TakeBack("group"), false).await });
    somebody_waits(&pool, false).await;
    let mut affiliates = pool.begin().await.expect("tx");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'agent', 'AFFILIATED_WITH')",
    )
    .bind(nodes[0])
    .bind(nodes[1])
    .execute(&mut *affiliates)
    .await
    .expect("an affiliation not committed yet");
    credits.commit().await.expect("commit");
    somebody_waits(&pool, true).await;
    affiliates.commit().await.expect("commit");
    let e = back.await.expect("join").expect_err("not locked");
    assert!(e.contains("AGM12") && e.contains("40001"), "{e}");
    let r = done(&pool, a, &claims[..1], Act::TakeBack("group")).await;
    for n in nodes {
        assert_eq!(told(&r, n), kept("still_named"), "{r}");
    }
}

/// Two published claims, each with an author record of its own; the person who
/// published them, the records and the claims.
async fn two_published_authors(pool: &PgPool, tag: &str) -> (Uuid, Vec<Uuid>, Vec<Uuid>) {
    let (a, ga) = fixture::seed_human_operator(pool, tag).await;
    let (mut nodes, mut claims) = (Vec::new(), Vec::new());
    for i in 0..2 {
        let n = node(
            pool,
            Some(ga),
            &format!("Ada{i} Invented"),
            &format!("k{i}"),
        )
        .await;
        claims.push(
            partly(pool, a, ga, &format!("{tag}-{i}"), n, None)
                .await
                .claim,
        );
        nodes.push(n);
    }
    done(pool, a, &claims, Act::Publicize).await;
    (a, nodes, claims)
}

async fn credit(conn: &mut sqlx::PgConnection, author: Uuid, claim: Uuid) {
    sqlx::query(WRITE_EDGE.replace("reviewed", "AUTHORED").as_str())
        .bind(author)
        .bind(claim)
        .execute(conn)
        .await
        .expect("a credit");
}

/// A rehearsal neither waits for a writer of edges nor makes one wait. Mutation:
/// let it take the act's lock.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rehearsal_holds_up_no_edge(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-reh").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-reh-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let elsewhere = fixture::seed_public_claim(&pool, a, "elsewhere").await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(WRITE_EDGE)
        .bind(a)
        .bind(elsewhere)
        .execute(&mut *tx)
        .await
        .expect("an edge not committed yet");
    let r = run(&pool, a, &[d.claim], Act::TakeBack("group"), true)
        .await
        .expect("it does not wait");
    assert_eq!(told(&r, n), hidden(), "{r}");
    tx.commit().await.expect("commit");

    let mut conn = rehearsing(&pool, a, d.claim).await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await
        .expect("bounded");
    sqlx::query(WRITE_EDGE)
        .bind(a)
        .bind(elsewhere)
        .execute(&mut *tx)
        .await
        .expect("nobody waits for a rehearsal");
    tx.commit().await.expect("commit");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
}

/// `agent`'s rehearsal of taking `claim` back, not ended yet.
async fn rehearsing(
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut conn = pool.acquire().await.expect("conn");
    stamp(&mut conn, pool, agent).await;
    for sql in [
        "BEGIN",
        "SET LOCAL ROLE epigraph_app",
        "SET LOCAL epigraph.narrowing_rehearsal = 'on'",
    ] {
        sqlx::query(sql).execute(&mut *conn).await.expect(sql);
    }
    let out: String =
        sqlx::query_scalar("SELECT outcome FROM public.epigraph_narrow_claims($1, 'group', 'x')")
            .bind(vec![claim])
            .fetch_one(&mut *conn)
            .await
            .expect("rehearse");
    assert_eq!(out, "narrowed");
    conn
}

/// Any session can say it is rehearsing, and so go past the lock: what it did is
/// then refused at its commit, at the latest. Mutation: drop the trigger.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rehearsal_cannot_be_committed(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-nocommit").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-nocommit-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    for end in ["COMMIT", "SET CONSTRAINTS ALL IMMEDIATE"] {
        let mut conn = rehearsing(&pool, a, d.claim).await;
        sqlx::query("SET LOCAL epigraph.narrowing_rehearsal = 'off'")
            .execute(&mut *conn)
            .await
            .expect("too late");
        let e = sqlx::query(end)
            .execute(&mut *conn)
            .await
            .expect_err("refused");
        assert!(format!("{e:?}").contains("AGM13"), "{end}: {e:?}");
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        drop(conn);
        assert_eq!(reads(&pool, &[], "agents", &[n]).await, 1, "{end}");
        assert_eq!(reads(&pool, &[], "claims", &[d.claim]).await, 1, "{end}");
    }
}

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

/// A writer that has the table and then links the very claim is not ended by the
/// take-back, which has taken nothing it could wait for. Mutation: in 545, lock the
/// claims before `edges`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_links_that_reaches_the_claim_later_goes_first(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "tb-late").await;
    let n = node(&pool, Some(ga), "Ada Invented", "ada").await;
    let d = partly(&pool, a, ga, "tb-late-1", n, None).await;
    done(&pool, a, &[d.claim], Act::Publicize).await;
    let elsewhere = fixture::seed_public_claim(&pool, a, "elsewhere").await;

    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(WRITE_EDGE)
        .bind(a)
        .bind(elsewhere)
        .execute(&mut *tx)
        .await
        .expect("an edge");
    let (p, claim) = (pool.clone(), d.claim);
    let back =
        tokio::spawn(async move { run(&p, a, &[claim], Act::TakeBack("group"), false).await });
    somebody_waits(&pool, true).await;
    sqlx::query("SET LOCAL lock_timeout = '3s'")
        .execute(&mut *tx)
        .await
        .expect("before the act gives up");
    sqlx::query(WRITE_EDGE)
        .bind(a)
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("a link to the claim itself");
    // Past `deadlock_timeout`.
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    tx.commit().await.expect("commit");
    let r = back
        .await
        .expect("join")
        .expect("the take-back runs after it");
    assert_eq!(told(&r, n), hidden(), "{r}");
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

/// The newest of these rows decides where a record goes back to, so not even the
/// maintenance role writes one with another date. Mutation: drop that condition.
#[sqlx::test(migrations = "../../migrations")]
async fn an_acts_row_is_dated_when_it_is_written(pool: PgPool) {
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        for (kind, at, refused) in [
            ("author.scope_left", "now()", false),
            ("author.scope_left", "now() - interval '1 day'", true),
            ("author.widened", "now() + interval '1 day'", true),
        ] {
            let r = sqlx::query(&format!(
                "INSERT INTO security_events (event_type, success, details, created_at) \
                 VALUES ($1, true, '{{}}', {at})"
            ))
            .bind(kind)
            .execute(&mut *conn)
            .await;
            assert_eq!(r.is_err(), refused, "{kind} at {at}: {r:?}");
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

/// 516 notes which rows of the audit log were there before it, so a role that
/// may own everything it touches but does not read every row of that log is
/// refused, and nothing changes. A role that does read them applies it.
/// Mutation: 516's `row_security_active` check dropped.
#[sqlx::test(migrations = false)]
async fn migration_516_refuses_a_role_that_does_not_read_every_row(pool: PgPool) {
    migrate(&pool, &up_to(515)).await;
    let before = catalog(&pool).await;
    let owner: String = sqlx::query_scalar(
        "SELECT relowner::regrole::text FROM pg_class \
          WHERE oid = 'public.security_events'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("owner");
    // Roles are the server's, not the database's.
    let role = format!("test_516_{}", Uuid::new_v4().simple());
    let raw = |sql: String| {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("conn");
            let done = sqlx::raw_sql(&sql).execute(&mut *conn).await;
            sqlx::raw_sql("ROLLBACK; RESET SESSION AUTHORIZATION")
                .execute(&mut *conn)
                .await
                .expect("reset");
            done.map(|_| ()).map_err(|e| e.to_string())
        }
    };
    raw(format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS; GRANT {owner} TO {role}"
    ))
    .await
    .expect("role");
    let sql = repo_file("migrations/516_take_back_hides_authors.sql");
    // The session's own role, not `SET ROLE`: 516 asks for that one too.
    let as_role = format!("SET SESSION AUTHORIZATION {role}; BEGIN; {sql}; COMMIT;");
    let refused = raw(as_role).await;
    let after = catalog(&pool).await;
    raw(format!("REVOKE {owner} FROM {role}; DROP ROLE {role}"))
        .await
        .expect("clean");
    let refused = refused.expect_err("refused");
    assert!(
        refused.contains("516: role") && refused.contains(&role),
        "{refused}"
    );
    assert_eq!(after, before, "nothing changed");
    raw(format!("BEGIN; {sql}; COMMIT;"))
        .await
        .expect("a role that reads every row");
    assert_ne!(catalog(&pool).await, before);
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
