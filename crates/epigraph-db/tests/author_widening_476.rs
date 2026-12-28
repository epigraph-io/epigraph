//! Migration 476 (backlog 34864fb5): a group's author node follows its claims
//! and papers on publicize and share, merges into the target scope's node of
//! the same ORCID, and a merge reverts and stays reverted.
//!
//! The acts run on the application role, stamped as the person. All names,
//! keys and ORCIDs are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ORCID: &str = "0000-0002-1825-0097";
const OTHER_ORCID: &str = "0000-0001-5109-3700";

// ===========================================================================
// Harness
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

/// One private document of `group`: a paper, a claim, and an author node.
struct Doc {
    paper: Uuid,
    claim: Uuid,
    node: Uuid,
    record: Uuid,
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
    let record = edge(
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
        node: node_id,
        record,
    }
}

async fn doc(
    pool: &PgPool,
    who: Uuid,
    group: Uuid,
    tag: &str,
    orcid: Option<&str>,
    name: &str,
) -> Doc {
    let n = node(pool, Some(group), name, orcid.unwrap_or(name)).await;
    doc_by(pool, who, group, tag, n, orcid, name).await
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
/// edges and, with `org`, the affiliation, whose id is returned.
async fn credited(pool: &PgPool, author: Uuid, claim: Uuid, org: Option<Uuid>) -> Option<Uuid> {
    let (a, c) = ((author, "agent"), (claim, "claim"));
    edge(pool, c, a, "ATTRIBUTED_TO", json!({"role": "author"})).await;
    edge(pool, a, c, "AUTHORED", json!({"prov": "authored"})).await;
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

/// `agent` publicizes (`team` `None`) or shares `claims` on the application
/// role; the act's author report.
async fn act(pool: &PgPool, agent: Uuid, claims: &[Uuid], team: Option<Uuid>) -> Value {
    act_reading(pool, agent, claims, team, None).await
}

/// [`act`], in a session whose readable groups are `reads` when given.
async fn act_reading(
    pool: &PgPool,
    agent: Uuid,
    claims: &[Uuid],
    team: Option<Uuid>,
    reads: Option<Uuid>,
) -> Value {
    let p = pool.clone();
    let ids = claims.to_vec();
    let done = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        if let Some(g) = reads {
            sqlx::query("SELECT set_config('epigraph.group_ids', $1, false)")
                .bind(g.to_string())
                .execute(&mut *conn)
                .await
                .expect("narrow the readable groups");
        }
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let sql = if team.is_some() {
            "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'share it')"
        } else {
            "SELECT outcome FROM public.epigraph_publicize_claims($1, 'open it up') \
              WHERE $2::uuid IS NULL"
        };
        let out: Result<Vec<String>, _> = sqlx::query_scalar(sql)
            .bind(&ids)
            .bind(team)
            .fetch_all(&mut *conn)
            .await;
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                sqlx::query("ROLLBACK")
                    .execute(&mut *conn)
                    .await
                    .expect("rollback");
                return (conn, Err(e));
            }
        };
        let report: Option<String> = sqlx::query_scalar(
            "SELECT NULLIF(current_setting('epigraph.author_widening_report', true), '')",
        )
        .fetch_one(&mut *conn)
        .await
        .expect("report");
        sqlx::query("COMMIT")
            .execute(&mut *conn)
            .await
            .expect("commit");
        let want = if team.is_some() {
            "shared"
        } else {
            "publicized"
        };
        let n = out.iter().filter(|o| *o == want).count();
        (conn, Ok((n, report)))
    })
    .await;
    let (n, report) = done.expect("the act on the app role");
    assert_eq!(n, claims.len(), "every claim moved");
    report.map_or(json!([]), |r| serde_json::from_str(&r).expect("json"))
}

async fn publicize(pool: &PgPool, agent: Uuid, claims: &[Uuid]) -> Value {
    act(pool, agent, claims, None).await
}

fn outcome(report: &Value, id: Uuid) -> (String, Option<String>, Option<Uuid>) {
    let row = report
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["agent_id"] == id.to_string())
        .unwrap_or_else(|| panic!("{id} is not in {report}"));
    (
        row["outcome"].as_str().expect("outcome").to_string(),
        row["why"].as_str().map(str::to_string),
        row["other_agent_id"]
            .as_str()
            .map(|s| s.parse().expect("uuid")),
    )
}

fn kept(why: &str, other: Option<Uuid>) -> (String, Option<String>, Option<Uuid>) {
    ("kept".into(), Some(why.into()), other)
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

fn n_edges(v: &Value) -> usize {
    v.as_object().expect("object").len()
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

async fn merged_into(pool: &PgPool, groups: &[Uuid], id: Uuid) -> Option<Uuid> {
    let groups = csv(groups);
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, &groups, "", "").await;
        let r: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_agent_merged_into($1)")
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .expect("merged_into");
        (conn, r)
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

// ===========================================================================
// 1. In place
// ===========================================================================

/// Publicizing the last private claim of a document publishes its author:
/// nobody outside the group sees the node or its edges before, everybody does
/// after, and both of its edges are public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stranger_finds_the_author_after_publicize_and_not_before(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-inplace").await;
    let (_s, gs) = fixture::seed_agent_with_group(&pool, "aw-stranger").await;
    let d = doc(&pool, a, ga, "aw-inplace-doc", Some(ORCID), "Ada Invented").await;
    assert_eq!(reads(&pool, &[gs], "agents", &[d.node]).await, 0);
    assert_eq!(reads(&pool, &[ga], "agents", &[d.node]).await, 1);

    let report = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&report, d.node), ("widened".into(), None, None));
    assert_eq!(scope_of(&pool, d.node).await, None);
    for groups in [vec![], vec![gs], vec![ga]] {
        assert_eq!(reads(&pool, &groups, "agents", &[d.node]).await, 1);
    }
    let at = edges_at(&pool, &[d.node]).await;
    assert_eq!(n_edges(&at), 2);
    for (id, e) in at.as_object().expect("object") {
        assert_eq!(e["visibility"], "public", "{e}");
        assert_eq!(
            reads(&pool, &[gs], "edges", &[id.parse().expect("uuid")]).await,
            1
        );
    }
    let setting: Option<String> = sqlx::query_scalar(
        "SELECT NULLIF(current_setting('epigraph.author_widening_act', true), '')",
    )
    .fetch_one(&pool)
    .await
    .expect("setting");
    assert_eq!(
        setting, None,
        "the declaration does not outlive the statement"
    );
}

/// A claim published from a document that stays private takes its author along
/// (the rule in `epigraph_author_widening_candidates`), and the authorship of
/// the private document stays private.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_of_a_published_claim_widens_while_the_document_stays_private(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-part").await;
    let d = doc(&pool, a, ga, "aw-part-doc", Some(ORCID), "Ada Invented").await;
    let still = fixture::seed_group_claim(&pool, a, ga, "still private").await;
    edge(
        &pool,
        (d.paper, "paper"),
        (still, "claim"),
        "asserts",
        json!({}),
    )
    .await;

    let report = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&report, d.node).0, "widened");
    assert_eq!(reads(&pool, &[], "papers", &[d.paper]).await, 0);
    let at = edges_at(&pool, &[d.node]).await;
    let vis = |rel: &str| {
        at.as_object()
            .expect("object")
            .values()
            .find(|e| e["relationship"] == rel)
            .expect("edge")["visibility"]
            .clone()
    };
    assert_eq!(vis("asserts"), "public");
    assert_eq!(vis("authored"), "group", "the document is not named");
}

/// An author of the group's other work only is not touched.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_the_act_does_not_reach_stays(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-other").await;
    let d = doc(&pool, a, ga, "aw-other-1", Some(ORCID), "Ada Invented").await;
    let e = doc(&pool, a, ga, "aw-other-2", Some(OTHER_ORCID), "Bo Invented").await;
    let before = (
        agent_row(&pool, e.node).await,
        edges_at(&pool, &[e.node]).await,
    );
    let report = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(report.as_array().expect("array").len(), 1, "{report}");
    assert_eq!(
        (
            agent_row(&pool, e.node).await,
            edges_at(&pool, &[e.node]).await
        ),
        before
    );
}

// ===========================================================================
// 2. The merge and its revert
// ===========================================================================

/// An ORCID match merges, whatever the spelling, and the revert puts back
/// every column of both rows and of every edge: one that was signed, one that
/// repeats what the survivor already said, one between the two nodes, and the
/// document's ingest record.
#[sqlx::test(migrations = "../../migrations")]
async fn an_orcid_match_merges_on_publicize_and_reverts_exactly(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-merge").await;
    let (_s, gs) = fixture::seed_agent_with_group(&pool, "aw-merge-stranger").await;
    let s = public_author(&pool, "aw-merge-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-merge-doc", Some(ORCID), "A. Invented").await;
    let twice = authored(&pool, s, d.paper, a, Some(ORCID), "Ada Invented").await;
    let between = edge(
        &pool,
        (d.node, "agent"),
        (s, "agent"),
        "related_to",
        json!({}),
    )
    .await;
    sqlx::query(
        "UPDATE edges SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2, \
                content_hash = decode(repeat('cd', 32), 'hex') \
          WHERE source_id = $1 AND relationship = 'asserts' OR id = $3",
    )
    .bind(d.node)
    .bind(a)
    .bind(d.record)
    .execute(&pool)
    .await
    .expect("sign");

    let rows = (agent_row(&pool, d.node).await, agent_row(&pool, s).await);
    let edges = edges_at(&pool, &[d.node, s]).await;
    let record = |pool: PgPool| async move {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(properties, signature, signer_id, content_hash) \
               FROM edges WHERE id = $1",
        )
        .bind(d.record)
        .fetch_one(&pool)
        .await
        .expect("record")
    };
    let record_before = record(pool.clone()).await;

    let report = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&report, d.node), ("merged".into(), None, Some(s)));
    assert_eq!(
        n_edges(&edges_at(&pool, &[d.node]).await),
        1,
        "only the retired one"
    );
    assert_eq!(
        record(pool.clone()).await[0]["ingest_authors"],
        json!([s]),
        "the document's record names the survivor"
    );
    // One authorship of the document is in force, by the survivor, public.
    let listed: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT source_id, visibility::text FROM edges WHERE target_id = $1 \
            AND relationship = 'authored' AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(d.paper)
    .fetch_all(&pool)
    .await
    .expect("authors");
    assert_eq!(listed, vec![(s, "public".to_string())]);
    let marker: Value = sqlx::query_scalar(
        "SELECT properties -> 'ingest_written' FROM edges \
          WHERE target_id = $1 AND relationship = 'authored' AND id <> $2",
    )
    .bind(d.paper)
    .bind(twice)
    .fetch_one(&pool)
    .await
    .expect("marker");
    assert_eq!(
        marker["author_orcid"], ORCID,
        "a moved edge keeps its marker"
    );
    let live: bool = sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(between)
        .fetch_one(&pool)
        .await
        .expect("between");
    assert!(!live, "the edge between the two is retired");
    // The merged row stays, unreadable outside its group, under another key.
    let after = agent_row(&pool, d.node).await;
    assert_ne!(after["scoped_name_key"], rows.0["scoped_name_key"]);
    assert_eq!(after["scope_group_id"], ga.to_string());
    assert_eq!(
        agent_row(&pool, s).await,
        rows.1,
        "the survivor's row is untouched"
    );
    // The redirect answers only a reader of both.
    assert_eq!(merged_into(&pool, &[ga], d.node).await, Some(s));
    assert_eq!(merged_into(&pool, &[gs], d.node).await, None);
    assert_eq!(merged_into(&pool, &[], d.node).await, None);

    let merge = live_merge(&pool, d.node).await;
    let refused = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut refused = Vec::new();
        for sql in [
            "SELECT public.epigraph_revert_agent_merge($1, 'no')::text",
            "SELECT public.epigraph_merge_authors($1, $1, 'no')::text",
            "SELECT id::text FROM public.agent_merges WHERE id = $1",
            "SELECT id::text FROM public.agent_kept_distinct WHERE id = $1",
        ] {
            let r = sqlx::query(sql)
                .bind(merge)
                .fetch_optional(&mut *conn)
                .await;
            refused.push(format!("{r:?}").contains("permission denied"));
        }
        (conn, refused)
    })
    .await;
    assert_eq!(
        refused,
        vec![true; 4],
        "operator state is not the application's"
    );

    let out = revert(&pool, merge).await.expect("revert");
    assert_eq!(out["edges_left"], json!([]), "{out}");
    assert_eq!(out["edges_reopened"], 2, "{out}");
    assert_eq!(out["records_restored"], 1, "{out}");
    assert!(out.get("identity_not_restored").is_none(), "{out}");
    assert_eq!(
        (agent_row(&pool, d.node).await, agent_row(&pool, s).await),
        rows
    );
    assert_eq!(record(pool.clone()).await, record_before);
    // `twice` follows the document, which stays public; all else is as it was.
    let mut want = edges;
    let mut got = edges_at(&pool, &[d.node, s]).await;
    for v in [&mut want, &mut got] {
        v.as_object_mut()
            .expect("object")
            .remove(&twice.to_string());
    }
    assert_eq!(got, want);
    assert_eq!(merged_into(&pool, &[ga], d.node).await, None);
    assert!(kept_distinct(&pool, s, d.node).await);
    let again = revert(&pool, merge).await.expect_err("once");
    assert!(again.contains("AGM03"), "{again}");
}

/// After a revert the pair stays apart when more of the same work is
/// published, and is reported.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reverted_pair_is_kept_distinct_by_the_next_act(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-kept").await;
    let s = public_author(&pool, "aw-kept-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-kept-1", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");

    let e = doc_by(
        &pool,
        a,
        ga,
        "aw-kept-2",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let before = agent_row(&pool, d.node).await;
    let report = publicize(&pool, a, &[e.claim]).await;
    assert_eq!(outcome(&report, d.node), kept("kept_distinct", Some(s)));
    assert_eq!(agent_row(&pool, d.node).await, before);
    assert_eq!(
        n_edges(&edges_at(&pool, &[d.node]).await),
        4,
        "both documents' edges stay on it"
    );
}

/// A and B are kept distinct; B is merged into C; A may not be merged into C.
#[sqlx::test(migrations = "../../migrations")]
async fn a_kept_pair_is_not_joined_through_a_third_node(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-third").await;
    let (b, gb) = fixture::seed_human_operator(&pool, "aw-third-b").await;
    let team = team_of(&pool, a).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(team)
    .bind(b)
    .execute(&pool)
    .await
    .expect("b joins");
    // A (a's) merges into B (the team's), and that is reverted.
    let bn = doc(&pool, b, gb, "aw-third-b1", Some(ORCID), "Ada Invented").await;
    act(&pool, b, &[bn.claim], Some(team)).await;
    let an = doc(&pool, a, ga, "aw-third-a1", Some(ORCID), "Ada Invented").await;
    let r = act(&pool, a, &[an.claim], Some(team)).await;
    assert_eq!(outcome(&r, an.node), ("merged".into(), None, Some(bn.node)));
    revert(&pool, live_merge(&pool, an.node).await)
        .await
        .expect("revert");
    // B merges into C, a public node.
    let c = public_author(&pool, "aw-third-c", Some(ORCID), "Ada Invented").await;
    let b2 = doc_by(
        &pool,
        a,
        team,
        "aw-third-b2",
        bn.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(a)
    .execute(&pool)
    .await
    .expect("admin");
    let r = publicize(&pool, a, &[b2.claim]).await;
    assert_eq!(outcome(&r, bn.node), ("merged".into(), None, Some(c)));
    // Neither node of (A, C) is named by the mark itself.
    let a2 = doc_by(
        &pool,
        a,
        ga,
        "aw-third-a2",
        an.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let r = publicize(&pool, a, &[a2.claim]).await;
    assert_eq!(outcome(&r, an.node), kept("kept_distinct", Some(c)));
}

/// A person merges a kept pair by naming both: the mark ends, and reverting
/// that merge sets it again. A person's merge widens nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_merges_a_kept_pair_by_naming_both(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-named").await;
    let s = public_author(&pool, "aw-named-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-named-1", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert!(kept_distinct(&pool, d.node, s).await);

    let m = merge_named(&pool, s, d.node).await.expect("named merge");
    assert!(!kept_distinct(&pool, d.node, s).await, "the mark ended");
    let ended: (Uuid, bool) =
        sqlx::query_as("SELECT ended_by_merge, ended_at IS NOT NULL FROM agent_kept_distinct")
            .fetch_one(&pool)
            .await
            .expect("one mark");
    assert_eq!(ended, (m, true));
    let public_moved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id IN ($2, $3) \
            AND visibility = 'public'",
    )
    .bind(s)
    .bind(d.claim)
    .bind(d.paper)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(public_moved, 0, "no edge became readable");

    revert(&pool, m).await.expect("revert the named merge");
    assert!(kept_distinct(&pool, d.node, s).await, "marked again");
    let e = doc_by(
        &pool,
        a,
        ga,
        "aw-named-2",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let r = publicize(&pool, a, &[e.claim]).await;
    assert_eq!(outcome(&r, d.node), kept("kept_distinct", Some(s)));
}

/// What a person's merge refuses, each leaving both nodes as they were.
#[sqlx::test(migrations = "../../migrations")]
async fn a_named_merge_refuses_what_it_may_not_do(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-ref-a").await;
    let (b, gb) = fixture::seed_human_operator(&pool, "aw-ref-b").await;
    let s = public_author(&pool, "aw-ref-pub", None, "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-ref-1", Some(ORCID), "Ada Invented").await;
    let e = doc(&pool, b, gb, "aw-ref-2", None, "Ada Invented").await;
    let f = doc(&pool, a, ga, "aw-ref-3", Some(OTHER_ORCID), "Ada Other").await;
    let ids = [s, d.node, e.node, f.node, a];
    let before = edges_at(&pool, &ids).await;
    for (canonical, duplicate, code) in [
        (d.node, d.node, "AGM06"),
        (Uuid::new_v4(), d.node, "AGM06"),
        (d.node, s, "AGM07"),
        (a, d.node, "AGM08"),
        (f.node, d.node, "AGM08"),
        // Another group's node: its members would read this group's edges.
        (e.node, d.node, "AGM10"),
    ] {
        let err = merge_named(&pool, canonical, duplicate)
            .await
            .expect_err(code);
        assert!(err.contains(code), "{code}: {err}");
    }
    let err = sqlx::query("SELECT public.epigraph_merge_authors($1, $2, '  ')")
        .bind(s)
        .bind(d.node)
        .execute(&pool)
        .await
        .expect_err("no reason");
    assert!(format!("{err:?}").contains("AGM02"), "{err:?}");
    assert_eq!(edges_at(&pool, &ids).await, before);

    let m = merge_named(&pool, s, d.node).await.expect("merge");
    let err = merge_named(&pool, s, d.node).await.expect_err("twice");
    assert!(err.contains("AGM06"), "{err}");
    let err = revert(&pool, Uuid::new_v4()).await.expect_err("unknown");
    assert!(err.contains("AGM01"), "{err}");
    sqlx::query("UPDATE agents SET scoped_name_key = sha256('elsewhere') WHERE id = $1")
        .bind(d.node)
        .execute(&pool)
        .await
        .expect("change the retired key");
    let err = revert(&pool, m).await.expect_err("not the retired key");
    assert!(err.contains("AGM05"), "{err}");
}

/// The group ingests the author again between merge and revert: the newer node
/// keeps the key, the reverted one gets its edges and a key of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_after_the_group_ingested_again_leaves_the_key_with_the_newer_node(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-again").await;
    public_author(&pool, "aw-again-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-again-1", Some(ORCID), "Ada Invented").await;
    let old = agent_row(&pool, d.node).await;
    publicize(&pool, a, &[d.claim]).await;
    // The key is free again: this insert is the ingest's.
    let newer = doc(&pool, a, ga, "aw-again-2", Some(ORCID), "Ada Invented").await;

    let out = revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert_eq!(out["identity_not_restored"], newer.node.to_string());
    assert_eq!(out["edges_left"], json!([]));
    assert_eq!(
        agent_row(&pool, newer.node).await["scoped_name_key"],
        old["scoped_name_key"]
    );
    let key = agent_row(&pool, d.node).await["scoped_name_key"].clone();
    assert_ne!(key, old["scoped_name_key"]);
    assert!(key.is_string());
    assert_eq!(n_edges(&edges_at(&pool, &[d.node]).await), 2);
}

/// A merge into a node that was itself merged on is reverted last-first.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_of_merges_resolves_and_is_reverted_from_its_end(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-chain").await;
    let s = public_author(&pool, "aw-chain-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-chain-1", None, "Ada Invented").await;
    let e = doc(&pool, a, ga, "aw-chain-2", Some(ORCID), "A. Invented").await;
    let first = merge_named(&pool, e.node, d.node).await.expect("first");
    let r = publicize(&pool, a, &[e.claim]).await;
    assert_eq!(outcome(&r, e.node), ("merged".into(), None, Some(s)));
    assert_eq!(merged_into(&pool, &[ga], d.node).await, Some(s));
    let err = revert(&pool, first)
        .await
        .expect_err("the survivor moved on");
    assert!(err.contains("AGM04"), "{err}");
    revert(&pool, live_merge(&pool, e.node).await)
        .await
        .expect("the later one");
    revert(&pool, first).await.expect("then the first");
    assert_eq!(n_edges(&edges_at(&pool, &[d.node]).await), 2);
    assert_eq!(n_edges(&edges_at(&pool, &[e.node]).await), 2);
}

// ===========================================================================
// 3. What is kept
// ===========================================================================

/// A name match merges nothing: both nodes and all edges stay, the act says
/// so, and no name is written to the audit or the event log.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_match_merges_nothing_and_is_reported(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-name").await;
    let s = public_author(&pool, "aw-name-pub", None, "Zéphyrine  O'Invented").await;
    let d = doc(&pool, a, ga, "aw-name-doc", None, "zéphyrine oinvented").await;
    let rows = (agent_row(&pool, d.node).await, agent_row(&pool, s).await);
    let edges = edges_at(&pool, &[d.node, s]).await;
    let logged: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .expect("count");

    let report = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&report, d.node), kept("name_match", Some(s)));
    assert_eq!(
        (agent_row(&pool, d.node).await, agent_row(&pool, s).await),
        rows
    );
    assert_eq!(edges_at(&pool, &[d.node, s]).await, edges);
    let ev = events(&pool, "author.widened").await;
    assert_eq!(ev.len(), 1);
    assert!(
        !ev[0].to_string().to_lowercase().contains("invented"),
        "{}",
        ev[0]
    );
    let named: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT payload::text AS p FROM events OFFSET $1) x \
          WHERE p ILIKE '%invented%'",
    )
    .bind(logged)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(named, 0);
}

/// Every reason to keep a node, each on a node that would otherwise merge.
#[sqlx::test(migrations = "../../migrations")]
async fn nodes_that_are_no_plain_author_record_are_kept(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-keep").await;
    let s = public_author(&pool, "aw-keep-pub", Some(ORCID), "Ada Invented").await;

    let principal = doc(&pool, a, ga, "aw-keep-1", Some(ORCID), "P Invented").await;
    fixture::seed_group_claim(&pool, principal.node, ga, "filed by the node").await;
    let r = publicize(&pool, a, &[principal.claim]).await;
    assert_eq!(outcome(&r, principal.node), kept("principal", None));

    let (b, gb) = fixture::seed_human_operator(&pool, "aw-keep-b").await;
    let org = doc(&pool, b, gb, "aw-keep-2", Some(ORCID), "O Invented").await;
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(org.node)
        .execute(&pool)
        .await
        .expect("label");
    let r = publicize(&pool, b, &[org.claim]).await;
    assert_eq!(outcome(&r, org.node), kept("organisation", None));

    let (c, gc) = fixture::seed_human_operator(&pool, "aw-keep-c").await;
    let two = doc(&pool, c, gc, "aw-keep-3", Some(ORCID), "T Invented").await;
    let p = paper(&pool, "10.5555/aw-keep-3b", "group", gc).await;
    authored(&pool, two.node, p, c, Some(OTHER_ORCID), "T Invented").await;
    let r = publicize(&pool, c, &[two.claim]).await;
    assert_eq!(outcome(&r, two.node), kept("conflicting_orcid", None));

    let (e, ge) = fixture::seed_human_operator(&pool, "aw-keep-e").await;
    let rep = doc(&pool, e, ge, "aw-keep-4", Some(ORCID), "R Invented").await;
    edge(
        &pool,
        (e, "agent"),
        (rep.paper, "paper"),
        "authored",
        json!({"replaces_author": rep.node}),
    )
    .await;
    let r = publicize(&pool, e, &[rep.claim]).await;
    assert_eq!(outcome(&r, rep.node), kept("author_replacement", None));

    let merges: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_merges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(merges, 0);
    assert_eq!(n_edges(&edges_at(&pool, &[s]).await), 1);
}

/// `agents.orcid` is what an agent says about itself: it merges nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_self_stated_orcid_causes_no_merge(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-self").await;
    let claims_it = public_author(&pool, "aw-self-pub", None, "Someone Else").await;
    sqlx::query("UPDATE agents SET orcid = $2 WHERE id = $1")
        .bind(claims_it)
        .bind(ORCID)
        .execute(&pool)
        .await
        .expect("state an orcid");
    let d = doc(&pool, a, ga, "aw-self-doc", Some(ORCID), "Ada Invented").await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), ("widened".into(), None, None));

    // Nor when it is the moving node that states one the target recorded.
    public_author(&pool, "aw-self-pub2", Some(OTHER_ORCID), "Bo Invented").await;
    let e = doc(&pool, a, ga, "aw-self-doc2", None, "Cy Invented").await;
    sqlx::query("UPDATE agents SET orcid = $2 WHERE id = $1")
        .bind(e.node)
        .bind(OTHER_ORCID)
        .execute(&pool)
        .await
        .expect("state an orcid");
    let r = publicize(&pool, a, &[e.claim]).await;
    assert_eq!(outcome(&r, e.node), ("widened".into(), None, None));
}

/// An edge declared private to a group the move leaves no room for keeps the
/// whole node, and nothing of the attempt remains.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_with_no_room_keeps_the_node(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-decl").await;
    let team = team_of(&pool, a).await;
    let (_o, go) = fixture::seed_agent_with_group(&pool, "aw-decl-o").await;
    let holder = doc(&pool, a, team, "aw-decl-team", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-decl-doc", Some(ORCID), "Ada Invented").await;
    // Declared to a third group between a public row and the node.
    let world = fixture::seed_public_claim(&pool, a, "a public claim").await;
    let declared: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'agent', $2, 'claim', 'reviewed', 'group', $3, $4) RETURNING id",
    )
    .bind(d.node)
    .bind(world)
    .bind(ga)
    .bind(go)
    .fetch_one(&pool)
    .await
    .expect("declared edge");
    let before = (
        agent_row(&pool, d.node).await,
        edges_at(&pool, &[d.node, holder.node]).await,
    );
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(
        outcome(&r, d.node),
        kept("declared_edge", Some(holder.node))
    );
    let after = edges_at(&pool, &[d.node, holder.node]).await;
    assert_eq!(agent_row(&pool, d.node).await, before.0);
    assert_eq!(after[declared.to_string()], before.1[declared.to_string()]);
    assert_eq!(n_edges(&after), n_edges(&before.1));
}

/// 371's link goes with the author record and comes back; two records linked
/// to two people are kept apart.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identity_link_moves_with_the_merge_and_a_conflict_keeps_both(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-link").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-link-h").await;
    let s = public_author(&pool, "aw-link-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-link-doc", Some(ORCID), "Ada Invented").await;
    let link = |ingest: Uuid, human: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO agent_identity_links (ingest_agent_id, human_agent_id, approved_by, \
                                                   reason) VALUES ($1, $2, $2, 'seeded')",
            )
            .bind(ingest)
            .bind(human)
            .execute(&pool)
            .await
            .expect("link");
        }
    };
    let live = || async {
        sqlx::query_as::<_, (Uuid, Uuid)>(
            "SELECT ingest_agent_id, human_agent_id FROM agent_identity_links \
              WHERE revoked_at IS NULL ORDER BY 1",
        )
        .fetch_all(&pool)
        .await
        .expect("links")
    };
    link(d.node, h).await;
    publicize(&pool, a, &[d.claim]).await;
    assert_eq!(live().await, vec![(s, h)]);
    let out = revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert_eq!(out["links_restored"], 1, "{out}");
    assert_eq!(live().await, vec![(d.node, h)]);

    let (b, gb) = fixture::seed_human_operator(&pool, "aw-link-b").await;
    let e = doc(&pool, b, gb, "aw-link-doc2", Some(ORCID), "Ada Invented").await;
    link(e.node, b).await;
    link(s, h).await;
    let r = publicize(&pool, b, &[e.claim]).await;
    assert_eq!(outcome(&r, e.node), kept("identity_held", Some(s)));
    assert_eq!(live().await.len(), 3);
}

// ===========================================================================
// 4. Share
// ===========================================================================

/// Shared work takes its author into the team: in place, or into the team's
/// node of the same ORCID. A member reads it; a stranger does not.
#[sqlx::test(migrations = "../../migrations")]
async fn sharing_moves_the_author_or_merges_it_into_the_teams(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-share").await;
    let (_s, gs) = fixture::seed_agent_with_group(&pool, "aw-share-s").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-share-1", Some(ORCID), "Ada Invented").await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), ("widened".into(), None, None));
    assert_eq!(scope_of(&pool, d.node).await, Some(team));
    assert_eq!(reads(&pool, &[team], "agents", &[d.node]).await, 1);
    assert_eq!(reads(&pool, &[gs], "agents", &[d.node]).await, 0);
    assert_eq!(reads(&pool, &[], "agents", &[d.node]).await, 0);
    for e in edges_at(&pool, &[d.node])
        .await
        .as_object()
        .expect("o")
        .values()
    {
        assert_eq!(e["owner_group_id"], team.to_string(), "{e}");
        assert_eq!(e["co_owner_group_id"], Value::Null, "{e}");
    }

    let e = doc(&pool, a, ga, "aw-share-2", Some(ORCID), "A. Invented").await;
    let r = act(&pool, a, &[e.claim], Some(team)).await;
    assert_eq!(outcome(&r, e.node), ("merged".into(), None, Some(d.node)));
    assert_eq!(n_edges(&edges_at(&pool, &[d.node]).await), 4);
}

/// The answer and the event name the other node only to a session that may read
/// it. Mutation: drop the readable-groups filter from
/// `epigraph_widen_act_authors`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_the_session_cannot_read_is_not_named(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-unread").await;
    let team = team_of(&pool, a).await;
    let held = doc(&pool, a, team, "aw-unread-t", None, "Ada Invented").await;
    let blind = doc(&pool, a, ga, "aw-unread-1", None, "Ada Invented").await;
    let r = act_reading(&pool, a, &[blind.claim], Some(team), Some(ga)).await;
    assert_eq!(outcome(&r, blind.node), kept("name_match", None));
    let ev = events(&pool, "author.widened").await;
    assert_eq!(ev.len(), 1);
    assert!(
        !ev[0].to_string().contains(&held.node.to_string()),
        "{}",
        ev[0]
    );

    // The same act by a session that reads the team names it.
    let n = node(&pool, Some(ga), "Ada Invented", "aw-unread-2").await;
    let seen = doc_by(&pool, a, ga, "aw-unread-2", n, None, "Ada Invented").await;
    let r = act(&pool, a, &[seen.claim], Some(team)).await;
    assert_eq!(outcome(&r, seen.node), kept("name_match", Some(held.node)));
}

/// A team's node that has this node's key and records no ORCID may be the same
/// author or one of the same name: reported, not merged, and no key is taken
/// twice.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_node_known_by_its_key_alone_is_reported(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-key").await;
    let team = team_of(&pool, a).await;
    let old = node(&pool, Some(team), "A. Invented", ORCID).await;
    let d = doc(&pool, a, ga, "aw-key-doc", Some(ORCID), "Ada Invented").await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), kept("name_match", Some(old)));

    // Known by name only, one key means one name.
    let held = node(&pool, Some(team), "Renamed Since", "Bo Invented").await;
    let e = doc(&pool, a, ga, "aw-key-doc2", None, "Bo Invented").await;
    let r = act(&pool, a, &[e.claim], Some(team)).await;
    assert_eq!(outcome(&r, e.node), kept("name_match", Some(held)));
}

/// An author who also has work the team may not read is not taken from it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_with_other_private_work_is_not_shared(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-narrow").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-narrow-1", Some(ORCID), "Ada Invented").await;
    doc_by(
        &pool,
        a,
        ga,
        "aw-narrow-2",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), kept("narrower_reference", None));
    assert_eq!(scope_of(&pool, d.node).await, Some(ga));
    // The same work published: a private paper's edge stays private instead.
    let (b, gb) = fixture::seed_human_operator(&pool, "aw-narrow-b").await;
    let e = doc(
        &pool,
        b,
        gb,
        "aw-narrow-3",
        Some(OTHER_ORCID),
        "Bo Invented",
    )
    .await;
    let f = doc_by(
        &pool,
        b,
        gb,
        "aw-narrow-4",
        e.node,
        Some(OTHER_ORCID),
        "Bo Invented",
    )
    .await;
    let r = publicize(&pool, b, &[e.claim]).await;
    assert_eq!(outcome(&r, e.node).0, "widened");
    let private: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id IN ($2, $3) \
            AND visibility = 'group' AND owner_group_id = $4",
    )
    .bind(e.node)
    .bind(f.paper)
    .bind(f.claim)
    .bind(gb)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(private, 2);
}

/// The organization a published claim's author is affiliated with is published
/// with it, and the affiliation: for the public author the provenance route
/// credits, and for a group's own author node.
#[sqlx::test(migrations = "../../migrations")]
async fn an_organization_and_its_affiliation_follow_the_published_claim(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-org").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let link = credited(&pool, a, claim, Some(org)).await.expect("edge");
    assert_eq!(reads(&pool, &[], "agents", &[org]).await, 0);
    assert_eq!(reads(&pool, &[], "edges", &[link]).await, 0);
    assert_eq!(reads(&pool, &[ga], "agents", &[org]).await, 1);

    let r = publicize(&pool, a, &[claim]).await;
    assert_eq!(outcome(&r, org), ("widened".into(), None, None));
    assert_eq!(scope_of(&pool, org).await, None);
    assert_eq!(reads(&pool, &[], "agents", &[org]).await, 1, "a stranger");
    assert_eq!(reads(&pool, &[], "edges", &[link]).await, 1, "a stranger");

    let (b, gb) = fixture::seed_human_operator(&pool, "aw-org-b").await;
    let d = doc(&pool, b, gb, "aw-org-doc", None, "Ada Invented").await;
    let org = organization(&pool, Some(gb), "farrant_college").await;
    let link = credited(&pool, d.node, d.claim, Some(org))
        .await
        .expect("edge");
    let r = publicize(&pool, b, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node).0, "widened");
    assert_eq!(outcome(&r, org).0, "widened");
    assert_eq!(reads(&pool, &[], "edges", &[link]).await, 1);
}

/// An affiliation does not say which claim it was recorded for, so it is not
/// published while its author is credited on a claim that stays private, nor
/// while another author of the organization is.
#[sqlx::test(migrations = "../../migrations")]
async fn an_organization_waits_for_every_claim_of_its_authors(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-orgw").await;
    let (c, _) = fixture::seed_human_operator(&pool, "aw-orgw-c").await;
    let first = fixture::seed_group_claim(&pool, a, ga, "the first").await;
    let second = fixture::seed_group_claim(&pool, a, ga, "the second").await;
    let third = fixture::seed_group_claim(&pool, a, ga, "the third").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let link = credited(&pool, a, first, None).await;
    assert_eq!(link, None);
    let own = credited(&pool, a, second, Some(org)).await.expect("edge");

    // The author's other claim is private; then another author's is.
    let r = publicize(&pool, a, &[first]).await;
    assert_eq!(outcome(&r, org), kept("narrower_reference", None));
    let others = credited(&pool, c, third, Some(org)).await.expect("edge");
    let r = publicize(&pool, a, &[second]).await;
    assert_eq!(outcome(&r, org), kept("narrower_reference", None));
    assert_eq!(scope_of(&pool, org).await, Some(ga));
    assert_eq!(reads(&pool, &[], "agents", &[org]).await, 0);
    assert_eq!(reads(&pool, &[], "edges", &[own, others]).await, 0);

    let r = publicize(&pool, a, &[third]).await;
    assert_eq!(outcome(&r, org).0, "widened");
    assert_eq!(reads(&pool, &[], "edges", &[own, others]).await, 2);

    // An author the act keeps keeps its organization.
    public_author(&pool, "aw-orgw-pub", None, "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-orgw-doc", None, "Ada Invented").await;
    let org = organization(&pool, Some(ga), "farrant_college").await;
    credited(&pool, d.node, d.claim, Some(org)).await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node).1.as_deref(), Some("name_match"));
    assert_eq!(outcome(&r, org), kept("narrower_reference", None));
}

/// Every spelling of authorship that the claim ingest knows holds an
/// organization back, whatever its case, until that work is readable too.
#[sqlx::test(migrations = "../../migrations")]
async fn an_organization_waits_for_every_spelling_of_authorship(pool: PgPool) {
    use epigraph_db::{AGENT_SOURCE_AUTHORSHIP, AGENT_TARGET_AUTHORSHIP};
    let names = AGENT_SOURCE_AUTHORSHIP
        .iter()
        .map(|r| (*r, true))
        .chain(AGENT_TARGET_AUTHORSHIP.iter().map(|r| (*r, false)));
    let mut opened_early = Vec::new();
    for (i, (rel, agent_first)) in names.enumerate() {
        let (a, ga) = fixture::seed_human_operator(&pool, &format!("aw-sp{i}")).await;
        let (x, _) = fixture::seed_human_operator(&pool, &format!("aw-spx{i}")).await;
        let org = organization(&pool, Some(ga), &format!("wexcombe_{i}")).await;
        let first = fixture::seed_group_claim(&pool, a, ga, &format!("first {i}")).await;
        let second = fixture::seed_group_claim(&pool, a, ga, &format!("second {i}")).await;
        credited(&pool, x, first, None).await;
        let rel = if i % 2 == 0 {
            rel.to_string()
        } else {
            rel.to_uppercase()
        };
        let (agent, claim) = ((x, "agent"), (second, "claim"));
        let (src, tgt) = if agent_first {
            (agent, claim)
        } else {
            (claim, agent)
        };
        edge(&pool, src, tgt, &rel, json!({})).await;
        let link = edge(&pool, agent, (org, "agent"), "AFFILIATED_WITH", json!({})).await;
        let r = publicize(&pool, a, &[first]).await;
        if outcome(&r, org) != kept("narrower_reference", None)
            || reads(&pool, &[], "edges", &[link]).await != 0
        {
            opened_early.push(rel);
        }
    }
    assert_eq!(opened_early, Vec::<String>::new());
}

/// The rule's names are the ingest's two lists.
#[sqlx::test(migrations = "../../migrations")]
async fn the_authorship_names_are_the_ingests(pool: PgPool) {
    use epigraph_db::{AGENT_SOURCE_AUTHORSHIP, AGENT_TARGET_AUTHORSHIP};
    let sql: Vec<String> = sqlx::query_scalar(
        "SELECT n FROM unnest(public.epigraph_author_credit_names()) n ORDER BY n COLLATE \"C\"",
    )
    .fetch_all(&pool)
    .await
    .expect("names");
    let mut rust: Vec<&str> = AGENT_SOURCE_AUTHORSHIP
        .iter()
        .chain(AGENT_TARGET_AUTHORSHIP)
        .copied()
        .collect();
    rust.sort_unstable();
    assert_eq!(sql, rust);
}

/// Shared work takes the organization into the team after its author, which it
/// does not hold back; with other private work of the author's it stays.
#[sqlx::test(migrations = "../../migrations")]
async fn sharing_moves_the_organization_with_its_author(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-orgs").await;
    let (_s, gs) = fixture::seed_agent_with_group(&pool, "aw-orgs-s").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-orgs-1", None, "Ada Invented").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let link = credited(&pool, d.node, d.claim, Some(org))
        .await
        .expect("edge");
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node).0, "widened", "{r}");
    assert_eq!(outcome(&r, org).0, "widened", "{r}");
    assert_eq!(scope_of(&pool, org).await, Some(team));
    for (groups, n) in [(vec![team], 1), (vec![gs], 0), (vec![], 0), (vec![ga], 0)] {
        assert_eq!(reads(&pool, &groups, "agents", &[org]).await, n);
        assert_eq!(reads(&pool, &groups, "edges", &[link]).await, n);
    }

    // The author moves; the organization another private claim's author names
    // stays, and the affiliation stays readable to nobody new.
    let e = doc(&pool, a, ga, "aw-orgs-2", None, "Bo Invented").await;
    let kept_org = organization(&pool, Some(ga), "farrant_college").await;
    let link = credited(&pool, e.node, e.claim, Some(kept_org))
        .await
        .expect("edge");
    let private = fixture::seed_group_claim(&pool, a, ga, "stays private").await;
    credited(&pool, a, private, Some(kept_org)).await;
    let r = act(&pool, a, &[e.claim], Some(team)).await;
    assert_eq!(outcome(&r, e.node).0, "widened", "{r}");
    assert_eq!(outcome(&r, kept_org), kept("narrower_reference", None));
    assert_eq!(reads(&pool, &[team], "agents", &[kept_org]).await, 0);
    assert_eq!(reads(&pool, &[team], "edges", &[link]).await, 0);
}

/// An organization is never merged: the target's node of that name is
/// reported, and an author of the name is no match for it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_organization_of_a_known_name_is_reported_and_kept(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-orgn").await;
    let known = organization(&pool, None, "wexcombe_institute").await;
    node(&pool, None, "Orgfarrant College", "").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "a finding").await;
    let same = organization(&pool, Some(ga), "wexcombe_institute").await;
    let new = organization(&pool, Some(ga), "farrant_college").await;
    credited(&pool, a, claim, Some(same)).await;
    credited(&pool, a, claim, Some(new)).await;
    let r = publicize(&pool, a, &[claim]).await;
    assert_eq!(outcome(&r, same), kept("name_match", Some(known)));
    assert_eq!(scope_of(&pool, same).await, Some(ga));
    assert_eq!(outcome(&r, new).0, "widened");
    let merges: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_merges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(merges, 0);
}

/// An edge whose other end no longer exists takes no update that changes who
/// reads it. A move and a merge leave it where it is, a revert takes back the
/// one its merge moved (530) when that takes no owner away, and it stops none
/// of them.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_to_a_row_that_is_gone_stops_nothing(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-gone").await;
    let lose = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            for sql in [
                "SET LOCAL session_replication_role = replica",
                "DELETE FROM claims WHERE id = $1",
            ] {
                let q = sqlx::query(sql);
                let q = if sql.contains("$1") { q.bind(claim) } else { q };
                q.execute(&mut *tx).await.expect(sql);
            }
            tx.commit().await.expect("commit");
        }
    };
    let extra = |node: Uuid| {
        let pool = pool.clone();
        async move {
            let gone = fixture::seed_group_claim(&pool, a, ga, &format!("gone {node}")).await;
            let e = edge(
                &pool,
                (node, "agent"),
                (gone, "claim"),
                "asserts",
                json!({}),
            )
            .await;
            (gone, e)
        }
    };
    let at = |e: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String)>(
                "SELECT source_id, visibility::text FROM edges WHERE id = $1",
            )
            .bind(e)
            .fetch_one(&pool)
            .await
            .expect("edge")
        }
    };

    let d = doc(&pool, a, ga, "aw-gone-1", None, "Bo Invented").await;
    let (gone, dead) = extra(d.node).await;
    lose(gone).await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node).0, "widened");
    assert_eq!(at(dead).await, (d.node, "group".to_string()));

    let s = public_author(&pool, "aw-gone-pub", Some(ORCID), "Ada Invented").await;
    let e = doc(&pool, a, ga, "aw-gone-2", Some(ORCID), "A. Invented").await;
    let (gone, dead) = extra(e.node).await;
    let (later, moved) = extra(e.node).await;
    lose(gone).await;
    let r = publicize(&pool, a, &[e.claim]).await;
    assert_eq!(outcome(&r, e.node), ("merged".into(), None, Some(s)));
    assert_eq!(at(dead).await, (e.node, "group".to_string()));
    assert_eq!(at(moved).await.0, s);

    lose(later).await;
    let out = revert(&pool, live_merge(&pool, e.node).await)
        .await
        .expect("revert");
    assert_eq!(out["edges_left"], json!([]), "{out}");
    assert_eq!(at(moved).await, (e.node, "group".to_string()));
    assert_eq!(scope_of(&pool, e.node).await, Some(ga));

    // A share: 475 re-meets every edge of a node that changes groups.
    let team = team_of(&pool, a).await;
    let f = doc(&pool, a, ga, "aw-gone-3", None, "Cy Invented").await;
    let (gone, dead) = extra(f.node).await;
    lose(gone).await;
    let r = act(&pool, a, &[f.claim], Some(team)).await;
    assert_eq!(outcome(&r, f.node).0, "widened", "{r}");
    assert_eq!(scope_of(&pool, f.node).await, Some(team));
    assert_eq!(at(dead).await, (f.node, "group".to_string()));
}

/// A revert gives an edge its earlier owners back although its other end is
/// gone: a narrowing that only the tuple records is not lost, and does not stop
/// the revert.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowed_edge_to_a_row_that_is_gone_does_not_stop_a_revert(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-narrow-gone").await;
    let team = team_of(&pool, a).await;
    let s = public_author(&pool, "aw-narrow-gone-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-narrow-gone", Some(ORCID), "A. Invented").await;
    let gone = fixture::seed_group_claim(&pool, a, ga, "gone").await;
    let e = edge(
        &pool,
        (d.node, "agent"),
        (gone, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    sqlx::query("UPDATE edges SET co_owner_group_id = $2 WHERE id = $1")
        .bind(e)
        .bind(team)
        .execute(&pool)
        .await
        .expect("narrow by the tuple alone");
    let before = edges_at(&pool, &[d.node]).await;
    let m = merge_named(&pool, s, d.node).await.expect("merge");
    assert_eq!(
        n_edges(&edges_at(&pool, &[d.node]).await),
        0,
        "CALIBRATION: moved"
    );
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    sqlx::query("DELETE FROM claims WHERE id = $1")
        .bind(gone)
        .execute(&mut *tx)
        .await
        .expect("lose the claim");
    tx.commit().await.expect("commit");
    revert(&pool, m).await.expect("revert");
    assert_eq!(edges_at(&pool, &[d.node]).await, before);
}

/// The move back is refused when it would take an owner away: the edge was
/// narrowed by a co-owner that no end gives, and its public end is gone. The
/// revert leaves that one edge, says so, and takes the others back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_lists_an_edge_its_missing_end_keeps_from_moving(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-left-gone").await;
    let team = team_of(&pool, a).await;
    let s = public_author(&pool, "aw-left-gone-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-left-gone", Some(ORCID), "A. Invented").await;
    let gone = fixture::seed_public_claim(&pool, a, "a public claim, gone").await;
    let left = edge(
        &pool,
        (d.node, "agent"),
        (gone, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    sqlx::query("UPDATE edges SET co_owner_group_id = $2 WHERE id = $1")
        .bind(left)
        .bind(team)
        .execute(&pool)
        .await
        .expect("narrow by the tuple alone");
    let mut before = edges_at(&pool, &[d.node]).await;
    let m = merge_named(&pool, s, d.node).await.expect("merge");
    let merged = edges_at(&pool, &[s]).await[left.to_string()].clone();
    assert!(merged.is_object(), "CALIBRATION: moved to the survivor");
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    sqlx::query("DELETE FROM claims WHERE id = $1")
        .bind(gone)
        .execute(&mut *tx)
        .await
        .expect("lose the claim");
    tx.commit().await.expect("commit");

    let out = revert(&pool, m).await.expect("revert");
    assert_eq!(out["edges_left"], json!([left]), "{out}");
    assert_eq!(
        edges_at(&pool, &[s]).await[left.to_string()],
        merged,
        "as it was, at the survivor"
    );
    before
        .as_object_mut()
        .expect("object")
        .remove(&left.to_string());
    assert!(n_edges(&before) > 0, "CALIBRATION: other edges");
    assert_eq!(edges_at(&pool, &[d.node]).await, before);
}

/// A membership another transaction is giving the node is waited for, so the
/// act sees a principal and leaves it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_membership_not_yet_committed_is_waited_for(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-member").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-member-1", Some(ORCID), "Ada Invented").await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(team)
    .bind(d.node)
    .execute(&mut *tx)
    .await
    .expect("membership");
    let claims = [d.claim];
    let act = publicize(&pool, a, &claims);
    tokio::pin!(act);
    tokio::select! {
        r = &mut act => panic!("the act did not wait for the membership: {r}"),
        () = waiting(&pool) => {}
    }
    tx.commit().await.expect("commit");
    assert_eq!(outcome(&act.await, d.node), kept("principal", None));
    assert_eq!(scope_of(&pool, d.node).await, Some(ga));
}

/// One workflow may credit a public node on one claim and the group's node of
/// the same name on another. Publishing both leaves two nodes, each on its own
/// claim, and says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_and_a_group_node_of_one_name_both_stay(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-both").await;
    let public = node(&pool, None, "Ada Invented", "").await;
    let own = node(&pool, Some(ga), "Ada Invented", "Ada Invented").await;
    let old = fixture::seed_group_claim(&pool, a, ga, "an old step").await;
    let new = fixture::seed_group_claim(&pool, a, ga, "a new step").await;
    let kept_edge = edge(
        &pool,
        (public, "agent"),
        (old, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    let own_edge = edge(&pool, (own, "agent"), (new, "claim"), "asserts", json!({})).await;
    let r = publicize(&pool, a, &[old, new]).await;
    assert_eq!(r.as_array().expect("array").len(), 1, "{r}");
    assert_eq!(outcome(&r, own), kept("name_match", Some(public)));
    assert_eq!(scope_of(&pool, own).await, Some(ga));
    assert_eq!(reads(&pool, &[], "edges", &[kept_edge]).await, 1);
    assert_eq!(reads(&pool, &[], "edges", &[own_edge]).await, 0);
    assert_eq!(reads(&pool, &[ga], "edges", &[own_edge]).await, 1);
}

// ===========================================================================
// 5. At the same time
// ===========================================================================

/// Returns once a session is waiting for a row another transaction holds.
async fn waiting(pool: &PgPool) {
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
              WHERE NOT l.granted AND a.datname = current_database()",
        )
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if n > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Returns once `n` sessions of this database wait for a lock, one of them for
/// an advisory one.
async fn queued(pool: &PgPool, n: i64) {
    loop {
        let (waiting, on_identity): (i64, bool) = sqlx::query_as(
            "SELECT count(DISTINCT l.pid), COALESCE(bool_or(l.locktype = 'advisory'), false) \
               FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
              WHERE NOT l.granted AND a.datname = current_database()",
        )
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waiting >= n && on_identity {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Two groups publicize one ORCID at once: one public node. Both acts are under
/// way before either gets the identity: one waits for it, the other for it or
/// for the first act.
#[sqlx::test(migrations = "../../migrations")]
async fn two_groups_publicizing_one_orcid_at_once_leave_one_public_node(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-race-a").await;
    let (b, gb) = fixture::seed_human_operator(&pool, "aw-race-b").await;
    for round in 0..4 {
        let orcid = format!("0000-0002-0000-000{round}");
        let da = doc(
            &pool,
            a,
            ga,
            &format!("aw-race-a{round}"),
            Some(&orcid),
            &format!("A {round}"),
        )
        .await;
        let db = doc(
            &pool,
            b,
            gb,
            &format!("aw-race-b{round}"),
            Some(&orcid),
            &format!("B {round}"),
        )
        .await;
        let (ca, cb) = ([da.claim], [db.claim]);
        let mut gate = pool.begin().await.expect("tx");
        epigraph_db::IngestAuthorRepository::lock_identities_conn(
            &mut gate,
            &[format!("public:orcid:{orcid}")],
        )
        .await
        .expect("the identity's lock");
        let acts = async { tokio::join!(publicize(&pool, a, &ca), publicize(&pool, b, &cb)) };
        tokio::pin!(acts);
        tokio::select! {
            _ = &mut acts => panic!("round {round}: an act did not wait for the identity"),
            () = queued(&pool, 2) => {}
        }
        gate.commit().await.expect("release");
        acts.await;
        let public: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agents WHERE id IN ($1, $2) AND scope_group_id IS NULL",
        )
        .bind(da.node)
        .bind(db.node)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(public, 1, "round {round}");
    }
}

/// The act waits for an ingest that holds the identity and has not committed
/// its node, then merges into that node.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_waits_for_an_ingest_of_the_same_author(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-ingest").await;
    let (by, gby) = fixture::seed_agent_with_group(&pool, "aw-ingest-by").await;
    let p = paper(&pool, "10.5555/aw-ingest-pub", "public", gby).await;
    let d = doc(&pool, a, ga, "aw-ingest-doc", Some(ORCID), "Ada Invented").await;

    let mut tx = pool.begin().await.expect("tx");
    epigraph_db::IngestAuthorRepository::lock_identities_conn(
        &mut tx,
        &[format!("public:orcid:{ORCID}")],
    )
    .await
    .expect("the ingest's lock");
    let claims = [d.claim];
    let act = publicize(&pool, a, &claims);
    tokio::pin!(act);
    tokio::select! {
        _ = &mut act => panic!("the act did not wait for the ingest"),
        () = queued(&pool, 1) => {}
    }
    let s: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES (sha256('aw-ingest'), 'Ada I', 'seed-derived') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("node");
    sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
        .execute(&mut *tx)
        .await
        .expect("declare");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) VALUES ($1, 'agent', $2, 'paper', 'authored', $3)",
    )
    .bind(s)
    .bind(p)
    .bind(json!({"ingest_written": {"tool": "test", "by": by, "author_orcid": ORCID}}))
    .execute(&mut *tx)
    .await
    .expect("authored");
    tx.commit().await.expect("commit");
    let report = act.await;
    assert_eq!(outcome(&report, d.node), ("merged".into(), None, Some(s)));
}

/// The team's node leaves the team while the share waits for its row: what the
/// share read before the wait is read again, and nothing merges into it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_survivor_is_read_again_after_its_lock(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-left").await;
    let team = team_of(&pool, a).await;
    let t = doc(&pool, a, team, "aw-left-t", Some(ORCID), "Ada T").await;
    let d = doc(&pool, a, ga, "aw-left-d", Some(ORCID), "Ada G").await;
    let mut gate = pool.begin().await.expect("tx");
    sqlx::query("UPDATE agents SET scope_group_id = NULL, scoped_name_key = NULL WHERE id = $1")
        .bind(t.node)
        .execute(&mut *gate)
        .await
        .expect("leave the team");
    let claims = [d.claim];
    let share = act(&pool, a, &claims, Some(team));
    tokio::pin!(share);
    tokio::select! {
        r = &mut share => panic!("the share did not wait: {r}"),
        () = waiting(&pool) => {}
    }
    gate.commit().await.expect("commit");
    let r = share.await;
    assert_eq!(outcome(&r, d.node), ("widened".into(), None, None));
    assert_eq!(scope_of(&pool, d.node).await, Some(team));
}

/// A node of the ORCID that appears while the act waits for its rows is not
/// merged into unlocked: the act asks to be retried.
#[sqlx::test(migrations = "../../migrations")]
async fn a_survivor_that_appears_during_the_wait_asks_for_a_retry(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-late").await;
    let d = doc(&pool, a, ga, "aw-late-d", Some(ORCID), "Ada G").await;
    let mut gate = pool.begin().await.expect("tx");
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(d.node)
        .execute(&mut *gate)
        .await
        .expect("hold the node");
    let (p, claim) = (pool.clone(), d.claim);
    let act = tokio::spawn(async move { publicize(&p, a, &[claim]).await });
    waiting(&pool).await;
    // Written without the ingest's lock, so the act could not wait for it.
    public_author(&pool, "aw-late-pub", Some(ORCID), "Ada X").await;
    gate.commit().await.expect("release");
    let panic = act.await.expect_err("the act is refused").into_panic();
    let why = panic
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_else(|| "no message".into());
    assert!(why.contains("AGM12") && why.contains("40001"), "{why}");
    assert_eq!(scope_of(&pool, d.node).await, Some(ga));
}

/// An author known by name only has a lock as well. Mutation: take the lock
/// for ORCIDs only.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_waits_for_an_ingest_of_an_author_known_by_name(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-byname").await;
    let d = doc(&pool, a, ga, "aw-byname-1", None, "Ada Invented").await;
    let mut gate = pool.begin().await.expect("tx");
    epigraph_db::IngestAuthorRepository::lock_identities_conn(
        &mut gate,
        &["public:name:ada_invented".to_string()],
    )
    .await
    .expect("the ingest's lock");
    let claims = [d.claim];
    let act = publicize(&pool, a, &claims);
    tokio::pin!(act);
    tokio::select! {
        r = &mut act => panic!("the act did not wait for the ingest: {r}"),
        () = queued(&pool, 1) => {}
    }
    gate.commit().await.expect("release");
    assert_eq!(outcome(&act.await, d.node).0, "widened");
}

/// A revert gives the group's key back, so it waits for an ingest that is
/// creating the group's node. Mutation: take no lock in the revert.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_waits_for_the_groups_ingest(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-rlock").await;
    public_author(&pool, "aw-rlock-pub", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-rlock-1", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    let merge = live_merge(&pool, d.node).await;
    let mut gate = pool.begin().await.expect("tx");
    epigraph_db::IngestAuthorRepository::lock_identities_conn(
        &mut gate,
        &[format!("{ga}:orcid:{ORCID}")],
    )
    .await
    .expect("the ingest's lock");
    let back = revert(&pool, merge);
    tokio::pin!(back);
    tokio::select! {
        r = &mut back => panic!("the revert did not wait for the ingest: {r:?}"),
        () = queued(&pool, 1) => {}
    }
    gate.commit().await.expect("release");
    back.await.expect("revert");
}

/// An act that is stopped once, right after it read the edges of its nodes: at
/// its next scope change, or, when it is to merge, at an edge between the two
/// nodes that `gate` holds.
#[derive(Clone, Copy, Debug)]
struct Way {
    share: bool,
    merge: bool,
}

struct Paused {
    a: Uuid,
    ga: Uuid,
    team: Option<Uuid>,
    d: Doc,
    at: Uuid,
    /// A public claim and a public organization: an edge to either goes where
    /// the node goes.
    world: Uuid,
    org: Uuid,
    gate: sqlx::Transaction<'static, sqlx::Postgres>,
}

async fn paused(pool: &PgPool, way: Way) -> Paused {
    let (a, ga) = fixture::seed_human_operator(pool, "aw-mid").await;
    let team = if way.share {
        Some(team_of(pool, a).await)
    } else {
        None
    };
    let d = doc(pool, a, ga, "aw-mid-d", Some(ORCID), "Ada Invented").await;
    let world = fixture::seed_public_claim(pool, a, "a public claim").await;
    let org = organization(pool, None, "wexcombe_institute").await;
    // Another author's work with it that stays private: its affiliations wait.
    let private = fixture::seed_group_claim(pool, a, ga, "stays private").await;
    let other = public_author(pool, "aw-mid-other", None, "Bo Invented").await;
    credited(pool, other, private, Some(org)).await;
    let mut at = d.node;
    let mut gate = pool.begin().await.expect("tx");
    if way.merge {
        at = match team {
            None => public_author(pool, "aw-mid-into", Some(ORCID), "Ada Invented").await,
            Some(t) => {
                doc(pool, a, t, "aw-mid-into", Some(ORCID), "Ada Invented")
                    .await
                    .node
            }
        };
        let between = edge(pool, (d.node, "agent"), (at, "agent"), "knows", json!({})).await;
        sqlx::query("SELECT 1 FROM edges WHERE id = $1 FOR UPDATE")
            .bind(between)
            .execute(&mut *gate)
            .await
            .expect("hold the edge between the nodes");
    } else {
        sqlx::raw_sql(
            "CREATE FUNCTION public.test_pause() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_advisory_xact_lock(476476); RETURN NEW; END $$; \
             CREATE TRIGGER aaa_test_pause BEFORE UPDATE OF scope_group_id ON public.agents \
                 FOR EACH ROW EXECUTE FUNCTION public.test_pause()",
        )
        .execute(pool)
        .await
        .expect("the pause");
        sqlx::query("SELECT pg_advisory_xact_lock(476476)")
            .execute(&mut *gate)
            .await
            .expect("hold the pause");
    }
    Paused {
        a,
        ga,
        team,
        d,
        at,
        world,
        org,
        gate,
    }
}

/// An edge of the node that comes while a merge of the node is under way: the merge
/// has the node, so the edge waits for it (544), is stored where the node then is,
/// and the act does not name it.
async fn an_edge_written_during_a_merge_waits_for_it(pool: PgPool, way: Way, affiliation: bool) {
    let w = paused(&pool, way).await;
    let (p, a, claim, team) = (pool.clone(), w.a, w.d.claim, w.team);
    let running = tokio::spawn(async move { act(&p, a, &[claim], team).await });
    waiting(&pool).await;
    let (p, node, org, world) = (pool.clone(), w.d.node, w.org, w.world);
    let late = tokio::spawn(async move {
        let n = (node, "agent");
        if affiliation {
            let by = json!({"prov": "affiliation"});
            edge(&p, n, (org, "agent"), "AFFILIATED_WITH", by).await
        } else {
            edge(&p, n, (world, "claim"), "AUTHORED", json!({})).await
        }
    });
    let by = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while sessions_waiting(&pool).await < 2 {
        assert!(!late.is_finished(), "the edge did not wait for the merge");
        assert!(std::time::Instant::now() < by, "nobody waits");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    w.gate.commit().await.expect("go on");
    let report = running.await.expect("the act goes through");
    let late = late.await.expect("the edge");
    assert_eq!(outcome(&report, w.d.node).0, "merged");
    assert!(!opened(&report).contains(&late), "{report}");
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
        .bind(late)
        .fetch_one(&pool)
        .await
        .expect("the edge");
    let scope = scope_of(&pool, w.d.node).await;
    assert_eq!(owner, scope.unwrap_or(Uuid::nil()), "where the node is");
}

async fn sessions_waiting(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
          WHERE NOT l.granted AND a.datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .expect("pg_locks")
}

/// Edges written and committed between the act's reading of its nodes' edges and
/// the node's move: the act asks to be retried and has changed nothing; the
/// retry holds the affiliation and names the authorship it opens.
async fn an_edge_written_meanwhile_is_not_opened_unseen(pool: PgPool, way: Way, affiliation: bool) {
    let w = paused(&pool, way).await;
    let (p, a, claim, team) = (pool.clone(), w.a, w.d.claim, w.team);
    let running = tokio::spawn(async move { act(&p, a, &[claim], team).await });
    waiting(&pool).await;
    let n = (w.d.node, "agent");
    let late = if affiliation {
        let by = json!({"prov": "affiliation"});
        edge(&pool, n, (w.org, "agent"), "AFFILIATED_WITH", by).await
    } else {
        edge(&pool, n, (w.world, "claim"), "AUTHORED", json!({})).await
    };
    w.gate.commit().await.expect("go on");
    let ended = running.await;
    let newcomers: Vec<Uuid> = team.into_iter().collect();
    let seen = reads(&pool, &newcomers, "edges", &[late]).await;
    let why = match ended {
        Ok(report) => panic!("the act went on; newcomers read {seen} of 1: {report}"),
        Err(e) => e
            .into_panic()
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    };
    assert!(why.contains("AGM12") && why.contains("40001"), "{why}");
    assert_eq!(seen, 0);
    assert_eq!(scope_of(&pool, w.d.node).await, Some(w.ga));

    let report = act(&pool, w.a, &[w.d.claim], team).await;
    assert_eq!(outcome(&report, w.d.node).0, "widened");
    let seen = reads(&pool, &newcomers, "edges", &[late]).await;
    assert_eq!(seen, i64::from(!affiliation), "{report}");
    assert_eq!(opened(&report).contains(&late), !affiliation, "{report}");
}

/// An edge with a node of another group is read by those in both groups. Once
/// the author is public it would be read by the other group alone: written
/// during the act, it is a retry, and the retry holds it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_in_place_sees_a_late_edge_to_another_group(pool: PgPool) {
    let way = Way {
        share: false,
        merge: false,
    };
    let w = paused(&pool, way).await;
    let (_h, gh) = fixture::seed_agent_with_group(&pool, "aw-mid-h").await;
    let org = organization(&pool, Some(gh), "yarrow_institute").await;
    let (p, a, claim) = (pool.clone(), w.a, w.d.claim);
    let running = tokio::spawn(async move { publicize(&p, a, &[claim]).await });
    waiting(&pool).await;
    let late = edge(
        &pool,
        (w.d.node, "agent"),
        (org, "agent"),
        "AFFILIATED_WITH",
        json!({}),
    )
    .await;
    w.gate.commit().await.expect("go on");
    let went_on = running.await.is_ok();
    assert_eq!(reads(&pool, &[gh], "edges", &[late]).await, 0);
    assert!(!went_on, "the act asks to be retried");
    let report = publicize(&pool, w.a, &[w.d.claim]).await;
    assert_eq!(outcome(&report, w.d.node).0, "widened");
    assert_eq!(reads(&pool, &[gh], "edges", &[late]).await, 0);
    assert_eq!(reads(&pool, &[w.ga, gh], "edges", &[late]).await, 1);
}

/// The other order: an edge whose insert read the node in its old group and that is
/// not committed when the act comes to the node. The act waits for it (544), so it
/// ends as one that came first: held or named, or a retry is asked for, and nobody
/// new reads one the act did not name.
async fn an_edge_not_committed_yet_is_waited_for(pool: PgPool, way: Way) {
    let w = paused(&pool, way).await;
    w.gate.commit().await.expect("no pause here");
    let mut slow = pool.begin().await.expect("tx");
    let late: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'agent', 'AFFILIATED_WITH'), \
                ($1, 'agent', $3, 'claim', 'AUTHORED') RETURNING id",
    )
    .bind(w.d.node)
    .bind(w.org)
    .bind(w.world)
    .fetch_all(&mut *slow)
    .await
    .expect("late edges");
    let (p, a, claim, team) = (pool.clone(), w.a, w.d.claim, w.team);
    let running = tokio::spawn(async move { act(&p, a, &[claim], team).await });
    waiting(&pool).await;
    slow.commit().await.expect("commit while the act waits");
    let newcomers: Vec<Uuid> = team.into_iter().collect();
    let report = match running.await {
        Ok(report) => report,
        Err(e) => {
            let why = e.into_panic().downcast_ref::<String>().cloned();
            let why = why.unwrap_or_default();
            assert!(why.contains("AGM12") && why.contains("40001"), "{why}");
            assert_eq!(reads(&pool, &newcomers, "edges", &late).await, 0);
            act(&pool, w.a, &[w.d.claim], team).await
        }
    };
    let want = if way.merge { "merged" } else { "widened" };
    assert_eq!(outcome(&report, w.d.node).0, want);
    let named = opened(&report);
    for id in &late {
        let seen = reads(&pool, &newcomers, "edges", &[*id]).await;
        assert_eq!(seen == 1, named.contains(id), "{report}");
    }
    assert!(w.at == w.d.node || way.merge);
}

macro_rules! meanwhile {
    ($($edge:ident $edge2:ident $after:ident: $share:literal, $merge:literal;)*) => {$(
        #[sqlx::test(migrations = "../../migrations")]
        async fn $edge(pool: PgPool) {
            let way = Way { share: $share, merge: $merge };
            if way.merge {
                an_edge_written_during_a_merge_waits_for_it(pool, way, true).await;
            } else {
                an_edge_written_meanwhile_is_not_opened_unseen(pool, way, true).await;
            }
        }
        #[sqlx::test(migrations = "../../migrations")]
        async fn $edge2(pool: PgPool) {
            let way = Way { share: $share, merge: $merge };
            if way.merge {
                an_edge_written_during_a_merge_waits_for_it(pool, way, false).await;
            } else {
                an_edge_written_meanwhile_is_not_opened_unseen(pool, way, false).await;
            }
        }
        #[sqlx::test(migrations = "../../migrations")]
        async fn $after(pool: PgPool) {
            let way = Way { share: $share, merge: $merge };
            an_edge_not_committed_yet_is_waited_for(pool, way).await;
        }
    )*};
}
meanwhile! {
    a_share_in_place_sees_a_late_affiliation a_share_in_place_sees_a_late_authorship
        a_share_in_place_waits_for_an_edge_not_committed_yet: true, false;
    a_share_by_merge_sees_a_late_affiliation a_share_by_merge_sees_a_late_authorship
        a_share_by_merge_waits_for_an_edge_not_committed_yet: true, true;
    a_publicize_in_place_sees_a_late_affiliation a_publicize_in_place_sees_a_late_authorship
        a_publicize_in_place_waits_for_an_edge_not_committed_yet: false, false;
    a_publicize_by_merge_sees_a_late_affiliation a_publicize_by_merge_sees_a_late_authorship
        a_publicize_by_merge_waits_for_an_edge_not_committed_yet: false, true;
}

/// `agent` takes its own claims back to its group on the application role, in a
/// transaction that `meanwhile` runs inside.
async fn narrowing<F, Fut, T>(pool: &PgPool, agent: Uuid, claims: &[Uuid], meanwhile: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let (p, ids) = (pool.clone(), claims.to_vec());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("begin");
        let out: Vec<String> = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_narrow_claims($1, 'group', 'take it back')",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await
        .expect("narrow");
        assert_eq!(out, vec!["narrowed"; ids.len()]);
        let r = meanwhile().await;
        sqlx::query("COMMIT")
            .execute(&mut *conn)
            .await
            .expect("commit");
        (conn, r)
    })
    .await
}

/// A public claim that `agent` published, and `node`'s authorship of it.
async fn published_work(pool: &PgPool, agent: Uuid, group: Uuid, node: Uuid) -> (Uuid, Uuid) {
    let claim = fixture::seed_group_claim(pool, agent, group, "published before").await;
    publicize(pool, agent, &[claim]).await;
    let by = edge(
        pool,
        (node, "agent"),
        (claim, "claim"),
        "AUTHORED",
        json!({}),
    )
    .await;
    (claim, by)
}

/// The other work of a shared author is being made private: the share waits for
/// it and then answers what it answers in order.
async fn a_share_waits_for_a_narrowing_claim(pool: PgPool, merge: bool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-nf").await;
    let team = team_of(&pool, a).await;
    if merge {
        doc(&pool, a, team, "aw-nf-into", Some(ORCID), "Ada Invented").await;
    }
    let d = doc(&pool, a, ga, "aw-nf-d", Some(ORCID), "Ada Invented").await;
    let (work, by) = published_work(&pool, a, ga, d.node).await;
    let (p, claim) = (pool.clone(), d.claim);
    let share = narrowing(&pool, a, &[work], || async {
        let mut share = tokio::spawn(async move { act(&p, a, &[claim], Some(team)).await });
        tokio::select! {
            r = &mut share => Err(r.expect("share")),
            () = waiting(&pool) => Ok(share),
        }
    })
    .await;
    let (waited, report) = match share {
        Ok(running) => (true, running.await.expect("share")),
        Err(report) => (false, report),
    };
    assert_eq!(reads(&pool, &[team], "edges", &[by]).await, 0, "{report}");
    assert_eq!(reads(&pool, &[ga], "edges", &[by]).await, 1);
    assert_eq!(outcome(&report, d.node), kept("narrower_reference", None));
    assert!(waited, "{report}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_share_in_place_waits_for_a_narrowing_claim(pool: PgPool) {
    a_share_waits_for_a_narrowing_claim(pool, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_share_by_merge_waits_for_a_narrowing_claim(pool: PgPool) {
    a_share_waits_for_a_narrowing_claim(pool, true).await;
}

/// The same for a document of the author, under every spelling of authorship
/// that a move opens; and a narrowing that is given up holds nothing back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_waits_for_a_narrowing_document(pool: PgPool) {
    for (i, (rel, keep)) in [
        ("authored", true),
        ("AUTHORED", true),
        ("asserts", true),
        ("attributed_to", true),
        ("authored", false),
    ]
    .into_iter()
    .enumerate()
    {
        let (a, ga) = fixture::seed_human_operator(&pool, &format!("aw-np{i}")).await;
        let team = team_of(&pool, a).await;
        let d = doc(
            &pool,
            a,
            ga,
            &format!("aw-np{i}"),
            None,
            &format!("Ada {i}"),
        )
        .await;
        let work = paper(&pool, &format!("10.5555/aw-np{i}-w"), "public", ga).await;
        let ends = ((d.node, "agent"), (work, "paper"));
        let (src, tgt) = if rel == "attributed_to" {
            (ends.1, ends.0)
        } else {
            ends
        };
        let by = edge(&pool, src, tgt, rel, json!({})).await;
        let mut narrow = pool.begin().await.expect("tx");
        sqlx::query("UPDATE papers SET visibility = 'group' WHERE id = $1")
            .bind(work)
            .execute(&mut *narrow)
            .await
            .expect("narrow the document");
        let (p, claim) = (pool.clone(), d.claim);
        let mut share = tokio::spawn(async move { act(&p, a, &[claim], Some(team)).await });
        let early = tokio::select! {
            r = &mut share => Some(r.expect("share")),
            () = waiting(&pool) => None,
        };
        if keep {
            narrow.commit().await.expect("commit");
        } else {
            narrow.rollback().await.expect("give up");
        }
        let waited = early.is_none();
        let report = match early {
            Some(r) => r,
            None => share.await.expect("share"),
        };
        let seen = reads(&pool, &[team], "edges", &[by]).await;
        assert_eq!(seen, i64::from(!keep), "{rel}: {report}");
        let want = if keep {
            kept("narrower_reference", None)
        } else {
            ("widened".into(), None, None)
        };
        assert_eq!(outcome(&report, d.node), want, "{rel}");
        assert!(waited, "{rel}: {report}");
    }
}

/// The other order: the claim is made private while the share is under way. The
/// narrowing waits for the share and takes the team's view of the authorship
/// back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowing_waits_for_the_share_of_the_author(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-sf").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-sf-d", Some(ORCID), "Ada Invented").await;
    let (work, by) = published_work(&pool, a, ga, d.node).await;
    // The share stops at its last statement, with every edge settled.
    sqlx::raw_sql(
        "CREATE FUNCTION public.test_pause() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock(476476); RETURN NEW; END $$; \
         CREATE TRIGGER aaa_test_pause BEFORE INSERT ON public.security_events \
             FOR EACH ROW WHEN (NEW.event_type = 'author.widened') \
             EXECUTE FUNCTION public.test_pause()",
    )
    .execute(&pool)
    .await
    .expect("the pause");
    let mut gate = pool.begin().await.expect("tx");
    sqlx::query("SELECT pg_advisory_xact_lock(476476)")
        .execute(&mut *gate)
        .await
        .expect("hold the pause");
    let (p, claim) = (pool.clone(), d.claim);
    let share = tokio::spawn(async move { act(&p, a, &[claim], Some(team)).await });
    queued(&pool, 1).await;
    let p = pool.clone();
    let mut back = tokio::spawn(async move { narrowing(&p, a, &[work], || async {}).await });
    let went_on = tokio::select! {
        r = &mut back => { r.expect("narrow"); true }
        () = queued(&pool, 2) => false,
    };
    let on_claim: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity s ON s.pid = l.pid \
                         WHERE s.datname = current_database() AND l.locktype = 'tuple' \
                           AND l.relation = 'public.claims'::regclass)",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_locks");
    gate.commit().await.expect("go on");
    let report = share.await.expect("share");
    assert_eq!(outcome(&report, d.node).0, "widened");
    if !went_on {
        back.await.expect("narrow");
    }
    assert_eq!(reads(&pool, &[team], "claims", &[work]).await, 0);
    assert_eq!(reads(&pool, &[team], "edges", &[by]).await, 0);
    assert_eq!(reads(&pool, &[team, ga], "edges", &[by]).await, 1);
    assert!(on_claim, "the narrowing waits for the claim's row");
}

/// A publicize waits for a narrowing document as well. The author is published;
/// its authorship of that document stays the group's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_waits_for_a_narrowing_document(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-pp").await;
    let d = doc(&pool, a, ga, "aw-pp-d", Some(ORCID), "Ada Invented").await;
    let work = paper(&pool, "10.5555/aw-pp-w", "public", ga).await;
    let by = authored(&pool, d.node, work, a, Some(ORCID), "Ada Invented").await;
    let mut narrow = pool.begin().await.expect("tx");
    sqlx::query("UPDATE papers SET visibility = 'group' WHERE id = $1")
        .bind(work)
        .execute(&mut *narrow)
        .await
        .expect("narrow the document");
    let (p, claim) = (pool.clone(), d.claim);
    let mut act = tokio::spawn(async move { publicize(&p, a, &[claim]).await });
    let early = tokio::select! {
        r = &mut act => Some(r.expect("publicize")),
        () = waiting(&pool) => None,
    };
    narrow.commit().await.expect("commit");
    let waited = early.is_none();
    let report = match early {
        Some(r) => r,
        None => act.await.expect("publicize"),
    };
    assert_eq!(reads(&pool, &[], "papers", &[work]).await, 0);
    assert_eq!(reads(&pool, &[], "edges", &[by]).await, 0, "{report}");
    assert_eq!(reads(&pool, &[ga], "edges", &[by]).await, 1);
    assert_eq!(outcome(&report, d.node), ("widened".into(), None, None));
    assert!(waited, "{report}");
}

/// The same for a claim, which needs no lock of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_waits_for_a_narrowing_claim(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-pc").await;
    let d = doc(&pool, a, ga, "aw-pc-d", Some(ORCID), "Ada Invented").await;
    let (work, by) = published_work(&pool, a, ga, d.node).await;
    let (p, claim) = (pool.clone(), d.claim);
    let act = narrowing(&pool, a, &[work], || async {
        let act = tokio::spawn(async move { publicize(&p, a, &[claim]).await });
        waiting(&pool).await;
        Some(act)
    })
    .await;
    let report = act.expect("started").await.expect("publicize");
    assert_eq!(outcome(&report, d.node), ("widened".into(), None, None));
    assert_eq!(reads(&pool, &[], "edges", &[by]).await, 0, "{report}");
    assert_eq!(reads(&pool, &[ga], "edges", &[by]).await, 1);
}

/// An edge the act has read is declared private by a transaction that is still
/// open when the act settles it: the act asks to be retried, and the retry
/// keeps the declaration.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_declared_private_meanwhile_asks_for_a_retry(pool: PgPool) {
    let way = Way {
        share: false,
        merge: false,
    };
    let w = paused(&pool, way).await;
    let n = (w.d.node, "agent");
    let by = edge(&pool, n, (w.world, "claim"), "AUTHORED", json!({})).await;
    let (p, a, claim) = (pool.clone(), w.a, w.d.claim);
    let running = tokio::spawn(async move { publicize(&p, a, &[claim]).await });
    waiting(&pool).await;
    let mut declare = pool.begin().await.expect("tx");
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, declared_owner_group_id = $2 \
          WHERE id = $1",
    )
    .bind(by)
    .bind(w.ga)
    .execute(&mut *declare)
    .await
    .expect("declare");
    w.gate.commit().await.expect("go on");
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity s ON s.pid = l.pid \
                             WHERE s.datname = current_database() AND NOT l.granted \
                               AND l.locktype = 'transactionid')",
        )
        .fetch_one(&pool)
        .await
        .expect("pg_locks");
        if blocked {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    declare.commit().await.expect("commit");
    let why = refusal(running).await;
    assert!(why.contains("AGM12") && why.contains("40001"), "{why}");
    assert_eq!(scope_of(&pool, w.d.node).await, Some(w.ga));
    let report = publicize(&pool, w.a, &[w.d.claim]).await;
    assert_eq!(outcome(&report, w.d.node).0, "widened");
    assert_eq!(reads(&pool, &[], "edges", &[by]).await, 0);
}

/// The database's text when the act in `running` was refused.
async fn refusal(running: tokio::task::JoinHandle<Value>) -> String {
    match running.await {
        Ok(report) => panic!("the act went on: {report}"),
        Err(e) => e
            .into_panic()
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    }
}

/// The team is creating its own node of an organization while a share moves the
/// group's: the share asks to be retried, and the retry reports the name.
#[sqlx::test(migrations = "../../migrations")]
async fn an_organization_the_team_is_creating_asks_for_a_retry(pool: PgPool) {
    use epigraph_db::AgentRepository;
    const NAME: &str = "Wexcombe Institute";
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-orgr").await;
    let team = team_of(&pool, a).await;
    let author = public_author(&pool, "aw-orgr-x", None, "Bo Invented").await;
    let claim = fixture::seed_group_claim(&pool, a, ga, "ours").await;
    let mut tx = pool.begin().await.expect("tx");
    let (ours, _) = AgentRepository::find_or_create_group_organization_conn(&mut tx, ga, NAME)
        .await
        .expect("the group's");
    tx.commit().await.expect("commit");
    credited(&pool, author, claim, Some(ours)).await;

    let mut tx = pool.begin().await.expect("tx");
    let (theirs, _) = AgentRepository::find_or_create_group_organization_conn(&mut tx, team, NAME)
        .await
        .expect("the team's");
    let p = pool.clone();
    let running = tokio::spawn(async move { act(&p, a, &[claim], Some(team)).await });
    waiting(&pool).await;
    tx.commit().await.expect("commit");
    let why = refusal(running).await;
    assert!(why.contains("AGM12") && why.contains("40001"), "{why}");
    assert_eq!(scope_of(&pool, ours).await, Some(ga));
    let report = act(&pool, a, &[claim], Some(team)).await;
    assert_eq!(outcome(&report, ours), kept("name_match", Some(theirs)));
}

// ===========================================================================
// 6. What an act opens, and what it says
// ===========================================================================

/// The edges the act opened, by agent row.
fn opened(report: &Value) -> std::collections::BTreeSet<Uuid> {
    report
        .as_array()
        .expect("array")
        .iter()
        .flat_map(|r| r["edges_opened"].as_array().cloned().unwrap_or_default())
        .map(|v| v.as_str().expect("id").parse().expect("uuid"))
        .collect()
}

async fn edges_of(pool: &PgPool, node: Uuid, doc: &Doc) -> std::collections::BTreeSet<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id IN ($2, $3)",
    )
    .bind(node)
    .bind(doc.claim)
    .bind(doc.paper)
    .fetch_all(pool)
    .await
    .expect("edges")
    .into_iter()
    .collect()
}

/// One act takes a node along, in place or into the target's node. Its
/// authorships open. An affiliation with a public organization that also
/// stands for work that stays private, and a `reviewed` edge, open to nobody
/// new, stay readable where they were, and the answer names what did open.
async fn only_authorships_open(pool: &PgPool, share: bool, merge: bool) {
    let (a, ga) = fixture::seed_human_operator(pool, "aw-open").await;
    let team = if share {
        Some(team_of(pool, a).await)
    } else {
        None
    };
    let into = match (merge, team) {
        (false, _) => None,
        (true, None) => Some(public_author(pool, "aw-open-pub", Some(ORCID), "Ada Invented").await),
        (true, Some(t)) => Some(
            doc(pool, a, t, "aw-open-t", Some(ORCID), "Ada Invented")
                .await
                .node,
        ),
    };
    let d = doc(pool, a, ga, "aw-open-1", Some(ORCID), "A. Invented").await;
    let org = organization(pool, None, "wexcombe_institute").await;
    // The affiliation's own claim: another author's, still private.
    let private = fixture::seed_group_claim(pool, a, ga, "stays private").await;
    let other = public_author(pool, "aw-open-other", None, "Bo Invented").await;
    credited(pool, other, private, Some(org)).await;
    let link = edge(
        pool,
        (d.node, "agent"),
        (org, "agent"),
        "AFFILIATED_WITH",
        json!({"prov": "affiliation"}),
    )
    .await;
    let world = fixture::seed_public_claim(pool, a, "a public claim").await;
    let reviewed = edge(
        pool,
        (d.node, "agent"),
        (world, "claim"),
        "reviewed",
        json!({}),
    )
    .await;
    let held = [link, reviewed];
    assert_eq!(reads(pool, &[ga], "edges", &held).await, 2, "CALIBRATION");

    let report = act(pool, a, &[d.claim], team).await;
    let at = into.unwrap_or(d.node);
    assert_eq!(
        outcome(&report, d.node).0,
        if merge { "merged" } else { "widened" }
    );
    let newcomers: Vec<Uuid> = team.into_iter().collect();
    assert_eq!(
        reads(pool, &newcomers, "edges", &held).await,
        0,
        "neither edge is an authorship"
    );
    let before: Vec<Uuid> = newcomers.iter().copied().chain([ga]).collect();
    assert_eq!(reads(pool, &before, "edges", &held).await, 2);
    let mine = edges_of(pool, at, &d).await;
    assert_eq!(mine.len(), 2);
    let ids: Vec<Uuid> = mine.iter().copied().collect();
    assert_eq!(reads(pool, &newcomers, "edges", &ids).await, 2);
    assert_eq!(opened(&report), mine, "{report}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_in_place_opens_only_authorships(pool: PgPool) {
    only_authorships_open(&pool, false, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_by_merge_opens_only_authorships(pool: PgPool) {
    only_authorships_open(&pool, false, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_share_in_place_opens_only_authorships(pool: PgPool) {
    only_authorships_open(&pool, true, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_share_by_merge_opens_only_authorships(pool: PgPool) {
    only_authorships_open(&pool, true, true).await;
}

/// The affiliation with a public organization was recorded for the author's
/// second claim: publishing the first does not open it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_affiliation_recorded_for_another_claim_stays_private(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-aff").await;
    let d = doc(&pool, a, ga, "aw-aff-1", Some(ORCID), "Ada Invented").await;
    let e = doc_by(
        &pool,
        a,
        ga,
        "aw-aff-2",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let org = organization(&pool, None, "wexcombe_institute").await;
    let link = credited(&pool, d.node, e.claim, Some(org))
        .await
        .expect("edge");
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node).0, "widened");
    assert_eq!(reads(&pool, &[], "edges", &[link]).await, 0);
    assert!(!opened(&r).contains(&link), "{r}");
}

/// Everything the organization's authors are credited on is published: the
/// affiliation opens and is named, and a revert takes it back exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn an_affiliation_whose_every_claim_is_public_opens_and_is_named(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-affo").await;
    let s = public_author(&pool, "aw-affo-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-affo-1", Some(ORCID), "A. Invented").await;
    let org = organization(&pool, None, "wexcombe_institute").await;
    let link = credited(&pool, d.node, d.claim, Some(org))
        .await
        .expect("edge");
    let before = edges_at(&pool, &[d.node]).await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(s)));
    assert_eq!(reads(&pool, &[], "edges", &[link]).await, 1);
    assert!(opened(&r).contains(&link), "{r}");
    assert_eq!(opened(&r).len(), n_edges(&before), "each one, once: {r}");
    revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert_eq!(edges_at(&pool, &[d.node]).await, before);
}

/// An answer with its ids replaced by names and its rows in one order.
fn told(rows: &Value, names: &[(Uuid, &str)]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .as_array()
        .expect("array")
        .iter()
        .map(|r| {
            let mut r = r.clone();
            if let Some(n) = r["edges_opened"].as_array().map(Vec::len) {
                r["edges_opened"] = json!(n);
            }
            let o = r.as_object_mut().expect("object");
            o.remove("merge_id");
            names
                .iter()
                .fold(r.to_string(), |s, (id, n)| s.replace(&id.to_string(), n))
        })
        .collect();
    out.sort();
    out
}

/// What another group's private row could change about an act.
#[derive(Clone, Copy)]
enum Unseen {
    CreditsTheOrganizationsAuthor,
    /// The credit alone is hidden: it is on a claim the person reads.
    CreditsTheAuthorOnOurClaim,
    IsAlsoTheSharedAuthors,
    RecordsAnotherOrcid,
    ReplacesTheAuthor,
}

/// The same act twice, without and with another group's private work, which
/// the acting person cannot read: answer and event are the same.
async fn unseen_work_changes_nothing(pool: &PgPool, case: Unseen) {
    let mut got = Vec::new();
    for hidden in [false, true] {
        let tag = format!("aw-unseen-{hidden}");
        let (g, gg) = fixture::seed_human_operator(pool, &format!("{tag}-g")).await;
        let (h, gh) = fixture::seed_human_operator(pool, &format!("{tag}-h")).await;
        let theirs = fixture::seed_group_claim(pool, h, gh, &format!("{tag} theirs")).await;
        let their_paper = paper(pool, &format!("10.5555/{tag}-h"), "group", gh).await;
        let on_ours = matches!(case, Unseen::CreditsTheAuthorOnOurClaim);
        let (r, names) = if on_ours || matches!(case, Unseen::CreditsTheOrganizationsAuthor) {
            let x = public_author(pool, &format!("{tag}-x"), None, &format!("Pub {hidden}")).await;
            let other = fixture::seed_group_claim(pool, g, gg, &format!("{tag} other")).await;
            if hidden && on_ours {
                // Declared to the other group as well as ours.
                let by: Uuid = sqlx::query_scalar(
                    "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                         relationship, visibility, owner_group_id, co_owner_group_id) \
                     VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', 'group', $3, $4) RETURNING id",
                )
                .bind(x)
                .bind(other)
                .bind(gg)
                .bind(gh)
                .fetch_one(pool)
                .await
                .expect("a credit declared to two groups");
                assert_eq!(reads(pool, &[gg], "claims", &[other]).await, 1);
                assert_eq!(reads(pool, &[gg], "edges", &[by]).await, 0);
            } else if hidden {
                credited(pool, x, theirs, None).await;
            }
            let c = fixture::seed_group_claim(pool, g, gg, &format!("{tag} ours")).await;
            let org = organization(pool, Some(gg), &format!("org_{hidden}")).await;
            credited(pool, x, c, Some(org)).await;
            (publicize(pool, g, &[c]).await, vec![(org, "org")])
        } else {
            let orcid = if hidden { ORCID } else { "0000-0002-0000-0001" };
            let name = format!("Ada {hidden}");
            let d = doc(pool, g, gg, &tag, Some(orcid), &name).await;
            let mut team = None;
            match case {
                Unseen::IsAlsoTheSharedAuthors => {
                    team = Some(team_of(pool, g).await);
                    if hidden {
                        let (n, c) = ((d.node, "agent"), (theirs, "claim"));
                        edge(pool, n, c, "asserts", json!({})).await;
                    }
                }
                Unseen::RecordsAnotherOrcid if hidden => {
                    authored(pool, d.node, their_paper, h, Some(OTHER_ORCID), &name).await;
                }
                Unseen::ReplacesTheAuthor if hidden => {
                    authored(pool, d.node, their_paper, h, Some(orcid), &name).await;
                    let (n, p) = ((h, "agent"), (their_paper, "paper"));
                    edge(pool, n, p, "authored", json!({"replaces_author": d.node})).await;
                }
                _ => {}
            }
            (act(pool, g, &[d.claim], team).await, vec![(d.node, "node")])
        };
        let ev = events(pool, "author.widened").await.pop().expect("event");
        let counts: Vec<(String, Value)> = ev
            .as_object()
            .expect("object")
            .iter()
            .filter(|(_, v)| v.is_number())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        got.push((told(&r, &names), told(&ev["authors"], &names), counts));
    }
    assert_eq!(got[0], got[1]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unseen_credit_does_not_change_the_organizations_answer(pool: PgPool) {
    unseen_work_changes_nothing(&pool, Unseen::CreditsTheOrganizationsAuthor).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unseen_credit_on_a_claim_one_reads_does_not_change_the_answer(pool: PgPool) {
    unseen_work_changes_nothing(&pool, Unseen::CreditsTheAuthorOnOurClaim).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unseen_claim_does_not_change_the_shared_authors_answer(pool: PgPool) {
    unseen_work_changes_nothing(&pool, Unseen::IsAlsoTheSharedAuthors).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unseen_orcid_does_not_change_the_authors_answer(pool: PgPool) {
    unseen_work_changes_nothing(&pool, Unseen::RecordsAnotherOrcid).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unseen_replacement_does_not_change_the_authors_answer(pool: PgPool) {
    unseen_work_changes_nothing(&pool, Unseen::ReplacesTheAuthor).await;
}

/// Two groups' public node carries its ORCID on an edge only the first can
/// read. The second group's act matches nothing on it: its author becomes a
/// second public node, and the answer ties no node to the ORCID.
#[sqlx::test(migrations = "../../migrations")]
async fn an_orcid_the_caller_cannot_read_matches_nothing(pool: PgPool) {
    let (h, gh) = fixture::seed_human_operator(&pool, "aw-orc-h").await;
    let (g, gg) = fixture::seed_human_operator(&pool, "aw-orc-g").await;
    let theirs = doc(&pool, h, gh, "aw-orc-1", Some(ORCID), "Ada Hidden").await;
    // The document keeps another private claim, so it and its edges stay.
    let still = fixture::seed_group_claim(&pool, h, gh, "still private").await;
    edge(
        &pool,
        (theirs.paper, "paper"),
        (still, "claim"),
        "asserts",
        json!({}),
    )
    .await;
    publicize(&pool, h, &[theirs.claim]).await;
    assert_eq!(scope_of(&pool, theirs.node).await, None, "CALIBRATION");
    let ours = doc(&pool, g, gg, "aw-orc-2", Some(ORCID), "Someone Else").await;
    let r = publicize(&pool, g, &[ours.claim]).await;
    assert_eq!(outcome(&r, ours.node), ("widened".into(), None, None));
    assert!(!r.to_string().contains(&theirs.node.to_string()), "{r}");
    // Its own group reads the marker, and merges on it.
    let again = doc(&pool, h, gh, "aw-orc-3", Some(ORCID), "A. Hidden").await;
    let r = publicize(&pool, h, &[again.claim]).await;
    assert_eq!(
        outcome(&r, again.node),
        ("merged".into(), None, Some(theirs.node))
    );
}

/// Whatever it is about the other node, the answer is the same one word.
#[sqlx::test(migrations = "../../migrations")]
async fn facts_of_the_other_node_answer_one_reason(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-fact").await;
    let s = public_author(&pool, "aw-fact-pub", Some(ORCID), "Ada Invented").await;
    fixture::seed_public_claim(&pool, s, "filed by the node").await;
    let d = doc(&pool, a, ga, "aw-fact-1", Some(ORCID), "A. Invented").await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), kept("identity_held", Some(s)));

    let o = "0000-0002-0000-0002";
    let s = public_author(&pool, "aw-fact-pub2", Some(o), "Bo Invented").await;
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(s)
        .execute(&pool)
        .await
        .expect("label");
    let d = doc(&pool, a, ga, "aw-fact-2", Some(o), "B. Invented").await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), kept("identity_held", Some(s)));
}

/// The team's node of that name is known by name only. The moving node has an
/// ORCID, taken from a merge a person made, under a key made from the name:
/// the shared key is a shared name, and merges nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_name_never_merges(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-same").await;
    let team = team_of(&pool, a).await;
    let c = doc(&pool, a, ga, "aw-same-c", None, "Ada Invented").await;
    let dup = doc(&pool, a, ga, "aw-same-d", Some(ORCID), "A. Invented").await;
    merge_named(&pool, c.node, dup.node).await.expect("named");
    let t = doc(&pool, a, team, "aw-same-t", None, "Ada Invented").await;
    let r = act(&pool, a, &[c.claim, dup.claim], Some(team)).await;
    assert_eq!(outcome(&r, c.node), kept("name_match", Some(t.node)));
    assert_eq!(scope_of(&pool, c.node).await, Some(ga));
}

/// The team's node under this key records another ORCID: reported, and the key
/// is not taken twice. Mutation: skip the look-up by key.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_node_of_the_same_key_and_another_orcid_is_reported(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-key2").await;
    let team = team_of(&pool, a).await;
    let n = node(&pool, Some(team), "Someone Else", ORCID).await;
    doc_by(
        &pool,
        a,
        team,
        "aw-key2-t",
        n,
        Some(OTHER_ORCID),
        "Someone Else",
    )
    .await;
    let d = doc(&pool, a, ga, "aw-key2-d", Some(ORCID), "Ada Invented").await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), kept("name_match", Some(n)));
}

/// An edge declared private to two groups leaves no room for the team: the
/// node stays, and the edge stays readable to its readers.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_with_no_room_keeps_the_node_in_place(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-room").await;
    let (_o, go) = fixture::seed_agent_with_group(&pool, "aw-room-o").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-room-1", Some(ORCID), "Ada Invented").await;
    let world = fixture::seed_public_claim(&pool, a, "a public claim").await;
    let declared: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'agent', $2, 'claim', 'reviewed', 'group', $3, $4) RETURNING id",
    )
    .bind(d.node)
    .bind(world)
    .bind(ga)
    .bind(go)
    .fetch_one(&pool)
    .await
    .expect("declared edge");
    assert_eq!(reads(&pool, &[ga, go], "edges", &[declared]).await, 1);
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), kept("declared_edge", None));
    assert_eq!(scope_of(&pool, d.node).await, Some(ga));
    assert_eq!(reads(&pool, &[ga, go], "edges", &[declared]).await, 1);
}

/// An agent an operator allows to bind authors is a principal.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_with_a_binding_allowance_is_kept(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-bind").await;
    let d = doc(&pool, a, ga, "aw-bind-1", Some(ORCID), "Ada Invented").await;
    // The allowance alone: the insert guard asks for the agent's own client,
    // which is a reason of its own.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    let n = sqlx::query(
        "INSERT INTO author_binding_clients (client_id, agent_id, operator_id, reason) \
         SELECT id, $1, $2, 'seeded' FROM oauth_clients WHERE agent_id = $2 LIMIT 1",
    )
    .bind(d.node)
    .bind(a)
    .execute(&mut *tx)
    .await
    .expect("allowance")
    .rows_affected();
    tx.commit().await.expect("commit");
    assert_eq!(n, 1, "CALIBRATION: the person has a client");
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), kept("principal", None));
}

/// A retracted authorship of private work holds back neither its author nor
/// an organization.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_reference_holds_nothing_back(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-retr").await;
    let team = team_of(&pool, a).await;
    let d = doc(&pool, a, ga, "aw-retr-1", None, "Ada Invented").await;
    let e = doc_by(&pool, a, ga, "aw-retr-2", d.node, None, "Ada Invented").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    credited(&pool, d.node, d.claim, Some(org)).await;
    credited(&pool, d.node, e.claim, None).await;
    let n = sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 minute' \
          WHERE $1 IN (source_id, target_id) AND ($2 IN (source_id, target_id) \
                                               OR $3 IN (source_id, target_id))",
    )
    .bind(d.node)
    .bind(e.claim)
    .bind(e.paper)
    .execute(&pool)
    .await
    .expect("retract")
    .rows_affected();
    assert_eq!(n, 4, "CALIBRATION: every edge to the second document");
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node).0, "widened", "{r}");
    assert_eq!(outcome(&r, org).0, "widened", "{r}");
}

/// The answer and the event say that a link to a person moved with a merge,
/// only to somebody that person is named to; the merge's record always does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_moved_identity_link_is_reported_to_who_may_know(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-l9").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-l9-h").await;
    for (i, human, told_it) in [(1, a, true), (2, h, false)] {
        let orcid = format!("0000-0002-0000-001{i}");
        let tag = format!("aw-l9-{i}");
        public_author(&pool, &format!("{tag}-p"), Some(&orcid), "Ada Invented").await;
        let d = doc(&pool, a, ga, &tag, Some(&orcid), &format!("Ada {i}")).await;
        sqlx::query(
            "INSERT INTO agent_identity_links (ingest_agent_id, human_agent_id, approved_by, \
                                               reason) VALUES ($1, $2, $2, 'seeded')",
        )
        .bind(d.node)
        .bind(human)
        .execute(&pool)
        .await
        .expect("link");
        let r = publicize(&pool, a, &[d.claim]).await;
        assert_eq!(outcome(&r, d.node).0, "merged", "{r}");
        let want = if told_it { json!(true) } else { Value::Null };
        assert_eq!(r[0]["identity_link_moved"], want, "{r}");
        let ev = events(&pool, "author.widened").await.pop().expect("event");
        assert_eq!(ev["authors"][0]["identity_link_moved"], want, "{ev}");
        let moved: i32 = sqlx::query_scalar(
            "SELECT jsonb_array_length(moved_identity_links) FROM agent_merges WHERE id = $1",
        )
        .bind(live_merge(&pool, d.node).await)
        .fetch_one(&pool)
        .await
        .expect("record");
        assert_eq!(moved, 1);
    }
}

// ===========================================================================
// 7. Reverts, and writes that reach a merged node
// ===========================================================================

/// The author list and signature of a document's ingest record.
async fn record_of(pool: &PgPool, record: Uuid) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array(properties -> 'ingest_authors', signature, signer_id, \
                                  content_hash) FROM edges WHERE id = $1",
    )
    .bind(record)
    .fetch_one(pool)
    .await
    .expect("record")
}

/// A document's record lists `authors`, signed.
async fn sign_record(pool: &PgPool, record: Uuid, signer: Uuid, authors: Value) {
    let mut tx = pool.begin().await.expect("tx");
    for sql in [
        "SELECT set_config('epigraph.ingest_record_edge', 'on', true), \
                set_config('epigraph.ingest_written_edge', 'on', true)",
        "UPDATE edges SET properties = jsonb_set(properties, '{ingest_authors}', $2) WHERE id = $1",
        "UPDATE edges SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2, \
                content_hash = decode(repeat('cd', 32), 'hex') WHERE id = $1",
    ] {
        let q = sqlx::query(sql);
        let q = if sql.contains("jsonb_set") {
            q.bind(record).bind(&authors)
        } else if sql.contains("$2") {
            q.bind(record).bind(signer)
        } else {
            q
        };
        q.execute(&mut *tx).await.expect(sql);
    }
    tx.commit().await.expect("commit");
}

/// Two authors of one document merge in one act, into two nodes or into one,
/// and both merges are reverted, in either order: the record has its list and
/// signature again, and every revert says which records are not yet back.
async fn two_merges_on_one_record(pool: &PgPool, into_one: bool, latest_first: bool) {
    let (a, ga) = fixture::seed_human_operator(pool, "aw-two").await;
    let x = public_author(pool, "aw-two-x", Some(ORCID), "Ada X").await;
    let other = if into_one { ORCID } else { OTHER_ORCID };
    let y = if into_one {
        x
    } else {
        public_author(pool, "aw-two-y", Some(other), "Bo Y").await
    };
    let d = doc(pool, a, ga, "aw-two-1", Some(ORCID), "Ada Invented").await;
    let b = node(pool, Some(ga), "Bo Invented", "bo").await;
    authored(pool, b, d.paper, a, Some(other), "Bo Invented").await;
    sign_record(pool, d.record, a, json!([d.node, b])).await;
    let before = (
        record_of(pool, d.record).await,
        edges_at(pool, &[d.node, b]).await,
    );
    let r = publicize(pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(x)));
    assert_eq!(outcome(&r, b), ("merged".into(), None, Some(y)));

    // The act goes by agent id.
    let mut order = [d.node, b];
    order.sort();
    if latest_first {
        order.reverse();
    }
    let first = revert(pool, live_merge(pool, order[0]).await)
        .await
        .expect("revert");
    let second = revert(pool, live_merge(pool, order[1]).await)
        .await
        .expect("revert");
    assert_eq!(record_of(pool, d.record).await, before.0);
    assert_eq!(edges_at(pool, &[d.node, b]).await, before.1);
    assert_eq!(second["records_restored"], 1, "{second}");
    assert_eq!(second["records_left"], json!([]), "{second}");
    // Reverting the older one first cannot give back the list it found.
    let left = if latest_first {
        json!([])
    } else {
        json!([d.record])
    };
    assert_eq!(first["records_left"], left, "{first}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_merges_on_one_record_revert_oldest_first(pool: PgPool) {
    two_merges_on_one_record(&pool, false, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_merges_on_one_record_revert_latest_first(pool: PgPool) {
    two_merges_on_one_record(&pool, false, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_merges_into_one_node_revert_oldest_first(pool: PgPool) {
    two_merges_on_one_record(&pool, true, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_merges_into_one_node_revert_latest_first(pool: PgPool) {
    two_merges_on_one_record(&pool, true, true).await;
}

/// A record that listed both the node and its survivor gets both back; one
/// that somebody has rewritten since gets the node back in the survivor's
/// place, unsigned, and is named.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_is_restored_or_named(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-list").await;
    let x = public_author(&pool, "aw-list-x", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-list-1", Some(ORCID), "Ada Invented").await;
    sign_record(&pool, d.record, a, json!([d.node, x])).await;
    let before = record_of(&pool, d.record).await;
    publicize(&pool, a, &[d.claim]).await;
    assert_eq!(record_of(&pool, d.record).await[0], json!([x]));
    let out = revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert_eq!(record_of(&pool, d.record).await, before);
    assert_eq!(out["records_left"], json!([]), "{out}");

    let y = public_author(&pool, "aw-list-y", Some(OTHER_ORCID), "Bo Y").await;
    let e = doc(&pool, a, ga, "aw-list-2", Some(OTHER_ORCID), "Bo Invented").await;
    publicize(&pool, a, &[e.claim]).await;
    let stranger = Uuid::new_v4();
    sign_record(&pool, e.record, a, json!([stranger, y])).await;
    let out = revert(&pool, live_merge(&pool, e.node).await)
        .await
        .expect("revert");
    assert_eq!(
        record_of(&pool, e.record).await,
        json!([[stranger, e.node], null, null, null])
    );
    assert_eq!(out["records_restored"], 0, "{out}");
    assert_eq!(out["records_left"], json!([e.record]), "{out}");
}

/// The group ingested the author again before the revert. Publicizing the
/// newer node's claim does not join what the revert separated.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reverted_pair_stays_apart_through_the_groups_newer_node(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-newer").await;
    let x = public_author(&pool, "aw-newer-x", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-newer-1", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    let again = doc(&pool, a, ga, "aw-newer-2", Some(ORCID), "Ada Invented").await;
    let out = revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert_eq!(out["identity_not_restored"], again.node.to_string());
    let r = publicize(&pool, a, &[again.claim]).await;
    assert_eq!(outcome(&r, again.node), kept("kept_distinct", Some(x)));
}

/// The newer node answers to another key than the reverted one: it carries the
/// ORCID of the merge, or the key of a node the reverted one had absorbed.
async fn a_newer_node_of_another_key(pool: PgPool, orcid_known: bool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-key").await;
    let x = public_author(&pool, "aw-key-x", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-key-1", None, "Ada Invented").await;
    let dup = doc(&pool, a, ga, "aw-key-2", Some(ORCID), "A. Invented").await;
    merge_named(&pool, d.node, dup.node).await.expect("merge");
    let r = publicize(&pool, a, &[d.claim, dup.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(x)));
    // `None`: the ORCID's key, but nothing records the ORCID on it yet.
    let n = node(&pool, Some(ga), "A. Invented", ORCID).await;
    let known = orcid_known.then_some(ORCID);
    let again = doc_by(&pool, a, ga, "aw-key-3", n, known, "A. Invented").await;
    // Another author of the group is not marked.
    let other = doc(&pool, a, ga, "aw-key-4", Some(OTHER_ORCID), "Bo Invented").await;
    if orcid_known {
        // Known by its ORCID alone.
        sqlx::query("UPDATE agents SET scoped_name_key = sha256('elsewhere') WHERE id = $1")
            .bind(n)
            .execute(&pool)
            .await
            .expect("another key");
    }
    let out = revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    assert!(kept_distinct(&pool, again.node, x).await, "{out}");
    assert!(kept_distinct(&pool, d.node, x).await, "{out}");
    assert!(!kept_distinct(&pool, other.node, x).await, "{out}");
    authored(&pool, n, again.paper, a, Some(ORCID), "A. Invented").await;
    let r = publicize(&pool, a, &[again.claim]).await;
    assert_eq!(outcome(&r, again.node), kept("kept_distinct", Some(x)));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_newer_node_with_the_merges_orcid_is_kept_apart(pool: PgPool) {
    a_newer_node_of_another_key(pool, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_newer_node_with_an_absorbed_nodes_key_is_kept_apart(pool: PgPool) {
    a_newer_node_of_another_key(pool, false).await;
}

/// The group's newer node was merged into the same survivor before the first
/// merge is reverted. That merge stands, and the revert names it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_names_the_newer_node_that_stays_merged(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-still").await;
    let x = public_author(&pool, "aw-still-x", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-still-1", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    let again = doc(&pool, a, ga, "aw-still-2", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[again.claim]).await;
    let (first, second) = (
        live_merge(&pool, d.node).await,
        live_merge(&pool, again.node).await,
    );
    // Written to it late: it records the ORCID, and is no node of its own.
    let late = paper(&pool, "10.5555/aw-still-3", "group", ga).await;
    authored(&pool, again.node, late, a, Some(ORCID), "Ada Invented").await;
    let out = revert(&pool, first).await.expect("revert");
    assert_eq!(out["newer_still_merged"], json!([again.node]), "{out}");
    assert_eq!(merged_into(&pool, &[ga], again.node).await, Some(x));
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_kept_distinct WHERE $1 IN (agent_low, agent_high)",
    )
    .bind(again.node)
    .fetch_one(&pool)
    .await
    .expect("marks");
    assert_eq!(marked, 0, "a merge that stands is not marked");
    let out = revert(&pool, second).await.expect("revert");
    assert_eq!(out.get("newer_still_merged"), None, "{out}");
}

/// A person joined a node with no ORCID to a public one that has an ORCID, and
/// took it back. The group's own node of that ORCID is no part of the mistake:
/// it still merges.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_merge_does_not_keep_the_real_author_apart(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-real").await;
    let x = public_author(&pool, "aw-real-x", Some(ORCID), "Ada X").await;
    let wrong = doc(&pool, a, ga, "aw-real-1", None, "Bo Invented").await;
    let real = doc(&pool, a, ga, "aw-real-2", Some(ORCID), "Ada Invented").await;
    let merge = merge_named(&pool, x, wrong.node).await.expect("merge");
    let out = revert(&pool, merge).await.expect("revert");
    assert!(kept_distinct(&pool, wrong.node, x).await, "{out}");
    let r = publicize(&pool, a, &[real.claim]).await;
    assert_eq!(outcome(&r, real.node), ("merged".into(), None, Some(x)));
}

/// What makes the merge's ORCID the reverted node's own: the merge was by it, or
/// the node records it again. Either is enough to know the group's newer node.
#[sqlx::test(migrations = "../../migrations")]
async fn a_newer_node_is_known_by_the_reverted_nodes_orcid(pool: PgPool) {
    for by_orcid in [true, false] {
        let (a, ga) = fixture::seed_human_operator(&pool, &format!("aw-own{by_orcid}")).await;
        let orcid = if by_orcid { ORCID } else { OTHER_ORCID };
        let tag = |n: u8| format!("aw-own-{by_orcid}-{n}");
        let x = public_author(&pool, &tag(0), Some(orcid), "Ada X").await;
        let d = doc(&pool, a, ga, &tag(1), Some(orcid), "Ada Invented").await;
        if by_orcid {
            publicize(&pool, a, &[d.claim]).await;
            // The authorship that recorded it is gone since.
            sqlx::query(
                "DELETE FROM edges WHERE source_id = $1 AND target_id = $2                     AND relationship = 'authored'",
            )
            .bind(x)
            .bind(d.paper)
            .execute(&pool)
            .await
            .expect("delete");
        } else {
            merge_named(&pool, x, d.node).await.expect("merge");
        }
        let newer = doc(&pool, a, ga, &tag(2), Some(orcid), "A. Invented").await;
        sqlx::query("UPDATE agents SET scoped_name_key = sha256($2::bytea) WHERE id = $1")
            .bind(newer.node)
            .bind(tag(3).into_bytes())
            .execute(&pool)
            .await
            .expect("another key");
        let out = revert(&pool, live_merge(&pool, d.node).await)
            .await
            .expect("revert");
        assert!(
            kept_distinct(&pool, newer.node, x).await,
            "{by_orcid}: {out}"
        );
    }
}

/// An ingest that found the node before its merge writes to it after. The next
/// act on that work takes everything left on the node to the survivor, opens
/// what the act opens and nothing else, and the merge still reverts exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_left_on_a_merged_node_follows_the_merge(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-stray").await;
    let s = public_author(&pool, "aw-stray-pub", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-stray-1", Some(ORCID), "Ada Invented").await;
    let between = edge(
        &pool,
        (d.node, "agent"),
        (s, "agent"),
        "related_to",
        json!({}),
    )
    .await;
    let mut want = edges_at(&pool, &[d.node]).await;
    let row = agent_row(&pool, d.node).await;
    publicize(&pool, a, &[d.claim]).await;
    let late = doc_by(
        &pool,
        a,
        ga,
        "aw-stray-2",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let kept_back = doc_by(
        &pool,
        a,
        ga,
        "aw-stray-3",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let strays = edges_at(&pool, &[d.node]).await;
    for (k, v) in strays.as_object().expect("object") {
        if *k != between.to_string() {
            want[k] = v.clone();
        }
    }
    let r = publicize(&pool, a, &[late.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(s)));
    assert_eq!(scope_of(&pool, d.node).await, Some(ga));
    let at_node = edges_at(&pool, &[d.node]).await;
    assert_eq!(n_edges(&at_node), 1, "only the retired one: {at_node}");
    let shown = edges_of(&pool, s, &late).await;
    assert_eq!(shown.len(), 2);
    assert_eq!(opened(&r), shown, "{r}");
    let ids: Vec<Uuid> = shown.into_iter().collect();
    assert_eq!(reads(&pool, &[], "edges", &ids).await, 2);
    let ids: Vec<Uuid> = edges_of(&pool, s, &kept_back).await.into_iter().collect();
    assert_eq!((ids.len(), reads(&pool, &[], "edges", &ids).await), (2, 0));
    assert_eq!(
        record_of(&pool, late.record).await[0],
        json!([s]),
        "the late document names the survivor"
    );
    // A second act on the same claim's document finds nothing left to move.
    let out = revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("the merge still reverts");
    assert_eq!(out["edges_left"], json!([]), "{out}");
    assert_eq!(edges_at(&pool, &[d.node]).await, want);
    assert_eq!(agent_row(&pool, d.node).await, row);
    assert_eq!(record_of(&pool, late.record).await[0], json!([d.node]));
}

/// The same through two merges, which are then reverted from the end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_left_at_the_start_of_a_chain_goes_to_its_end(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-strayc").await;
    let s = public_author(&pool, "aw-strayc-pub", Some(ORCID), "Ada X").await;
    let first = doc(&pool, a, ga, "aw-strayc-1", None, "Ada Invented").await;
    let second = doc(&pool, a, ga, "aw-strayc-2", Some(ORCID), "A. Invented").await;
    let nodes = [first.node, second.node];
    let mut want = edges_at(&pool, &nodes).await;
    let m1 = merge_named(&pool, second.node, first.node)
        .await
        .expect("named");
    publicize(&pool, a, &[second.claim]).await;
    let m2 = live_merge(&pool, second.node).await;
    let late = doc_by(
        &pool,
        a,
        ga,
        "aw-strayc-3",
        first.node,
        None,
        "Ada Invented",
    )
    .await;
    for (k, v) in edges_at(&pool, &nodes).await.as_object().expect("object") {
        want[k] = v.clone();
    }
    let r = publicize(&pool, a, &[late.claim]).await;
    assert_eq!(outcome(&r, first.node), ("merged".into(), None, Some(s)));
    assert_eq!(edges_of(&pool, s, &late).await.len(), 2);
    assert_eq!(n_edges(&edges_at(&pool, &nodes).await), 0);
    revert(&pool, m2).await.expect("the later one");
    revert(&pool, m1).await.expect("then the first");
    assert_eq!(edges_at(&pool, &nodes).await, want);
}

/// The survivor is the group's own node: the write reaches it, and it follows
/// the act as the author it now is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_left_on_a_merged_node_takes_its_survivor_along(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-strays").await;
    let dup = doc(&pool, a, ga, "aw-strays-1", None, "Ada Invented").await;
    let own = doc(&pool, a, ga, "aw-strays-2", Some(ORCID), "A. Invented").await;
    merge_named(&pool, own.node, dup.node).await.expect("named");
    let late = doc_by(&pool, a, ga, "aw-strays-3", dup.node, None, "Ada Invented").await;
    let r = publicize(&pool, a, &[late.claim]).await;
    assert_eq!(outcome(&r, own.node), ("widened".into(), None, None));
    assert_eq!(
        outcome(&r, dup.node),
        ("merged".into(), None, Some(own.node))
    );
    assert_eq!(scope_of(&pool, dup.node).await, Some(ga));
    let ids: Vec<Uuid> = edges_of(&pool, own.node, &late).await.into_iter().collect();
    assert_eq!((ids.len(), reads(&pool, &[], "edges", &ids).await), (2, 2));
}

/// The team's retired node keeps an edge that records the ORCID: it is no
/// match any more. Mutation: drop the merged-away condition where the act
/// reads the ORCID's nodes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_away_node_is_no_match_for_its_orcid(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-gone1").await;
    let team = team_of(&pool, a).await;
    let own = doc(&pool, a, team, "aw-gone1-t", None, "Bo Kept").await;
    let old = doc(&pool, a, team, "aw-gone1-o", None, "Ada Old").await;
    merge_named(&pool, own.node, old.node).await.expect("named");
    let p = paper(&pool, "10.5555/aw-gone1-late", "group", team).await;
    authored(&pool, old.node, p, a, Some(ORCID), "Ada Old").await;
    let d = doc(&pool, a, ga, "aw-gone1-d", Some(ORCID), "Ada Invented").await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), ("widened".into(), None, None));
}

/// Nor for its name. Mutation: drop the merged-away condition from
/// `epigraph_author_name_matches`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_away_node_is_no_match_for_its_name(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-gone2").await;
    let team = team_of(&pool, a).await;
    let own = doc(&pool, a, team, "aw-gone2-t", None, "Bo Kept").await;
    let old = doc(&pool, a, team, "aw-gone2-o", None, "Ada Invented").await;
    merge_named(&pool, own.node, old.node).await.expect("named");
    let d = doc(&pool, a, ga, "aw-gone2-d", None, "Ada Invented").await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), ("widened".into(), None, None));
}

/// Two public nodes record the ORCID, and a person separated the author from
/// the newer one: the act does not take the older one instead. Mutation: take
/// the oldest whatever the marks.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mark_against_one_of_two_nodes_of_an_orcid_holds(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-pref").await;
    let marked = public_author(&pool, "aw-pref-1", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-pref-d", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    let older = public_author(&pool, "aw-pref-2", Some(ORCID), "Ada Y").await;
    sqlx::query("UPDATE agents SET created_at = created_at - interval '1 day' WHERE id = $1")
        .bind(older)
        .execute(&pool)
        .await
        .expect("age it");
    let e = doc_by(
        &pool,
        a,
        ga,
        "aw-pref-e",
        d.node,
        Some(ORCID),
        "Ada Invented",
    )
    .await;
    let r = publicize(&pool, a, &[e.claim]).await;
    assert_eq!(outcome(&r, d.node), kept("kept_distinct", Some(marked)));
}

/// The survivor's authorship awaits its author's countersignature and the
/// moving one does not: they do not say the same, and both stay in force.
/// Mutation: drop the `pending_countersign` comparison.
#[sqlx::test(migrations = "../../migrations")]
async fn a_confirmed_authorship_is_not_closed_for_a_pending_one(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-pend").await;
    let s = public_author(&pool, "aw-pend-pub", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-pend-1", Some(ORCID), "Ada Invented").await;
    let marker = json!({"tool": "test", "by": a, "author_orcid": ORCID});
    edge(
        &pool,
        (s, "agent"),
        (d.paper, "paper"),
        "authored",
        json!({"ingest_written": marker, "pending_countersign": true}),
    )
    .await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(s)));
    let pending: Vec<bool> = sqlx::query_scalar(
        "SELECT COALESCE(properties ->> 'pending_countersign', 'false') = 'true' FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'authored' \
            AND valid_to IS NULL ORDER BY 1",
    )
    .bind(s)
    .bind(d.paper)
    .fetch_all(&pool)
    .await
    .expect("authorships");
    assert_eq!(pending, vec![false, true]);
}

// ===========================================================================
// 8. The undo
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

/// `docs/runbooks/476-undo.sql` returns the catalog to what it was below 476,
/// 406's act body byte for byte, and a second run changes nothing. Mutation:
/// a DROP removed from it, or one character of the re-stated body edited,
/// leaves an entry in the diff.
#[sqlx::test(migrations = false)]
async fn the_476_undo_returns_the_catalog_below_476(pool: PgPool) {
    migrate(&pool, &up_to(475)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(476)).await;
    assert!(
        catalog(&pool)
            .await
            .iter()
            .any(|e| e.starts_with("rel agent_merges ")),
        "CALIBRATION: 476 is applied"
    );
    let undo = repo_file("docs/runbooks/476-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 476"
        );
    }
}

/// The undo refuses, changing nothing, while a merge is live and while a pair
/// is kept distinct.
#[sqlx::test(migrations = false)]
async fn the_476_undo_refuses_while_a_merge_or_a_mark_stands(pool: PgPool) {
    migrate(&pool, &up_to(476)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-undo").await;
    public_author(&pool, "aw-undo-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-undo-doc", Some(ORCID), "Ada Invented").await;
    publicize(&pool, a, &[d.claim]).await;
    let before = catalog(&pool).await;
    let undo = repo_file("docs/runbooks/476-undo.sql");
    let refused = |why: &'static str| {
        let (pool, undo, before) = (pool.clone(), undo.clone(), before.clone());
        async move {
            let mut conn = pool.acquire().await.expect("conn");
            let err = sqlx::raw_sql(&undo)
                .execute(&mut *conn)
                .await
                .expect_err(why);
            assert!(format!("{err:?}").contains(why), "{err:?}");
            sqlx::query("ROLLBACK")
                .execute(&mut *conn)
                .await
                .expect("rollback");
            assert_eq!(catalog(&pool).await, before, "nothing was changed");
        }
    };
    refused("not reverted").await;
    revert(&pool, live_merge(&pool, d.node).await)
        .await
        .expect("revert");
    refused("kept distinct").await;
    sqlx::query("UPDATE agent_kept_distinct SET ended_at = now()")
        .execute(&pool)
        .await
        .expect("end the mark");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("then it applies");
}

/// While 479's `epigraph_share_lock_set` is installed the undo refuses, first
/// of all and changing nothing, whatever the ledger says; with 479 in the
/// ledger and the function gone (479 undone) it applies. The function here is
/// a stand-in with 479's signature. Mutation: the check removed from the undo,
/// or made to read `_sqlx_migrations`, fails this.
#[sqlx::test(migrations = false)]
async fn the_476_undo_refuses_while_479_is_in_place(pool: PgPool) {
    migrate(&pool, &up_to(475)).await;
    let below = catalog(&pool).await;
    migrate(&pool, &up_to(476)).await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.epigraph_share_lock_set(p_ids uuid[], p_home uuid, p_hull boolean) \
         RETURNS uuid[] LANGUAGE sql STABLE AS $$ SELECT p_ids $$",
    )
    .execute(&pool)
    .await
    .expect("479's function, by a stand-in");
    let undo = repo_file("docs/runbooks/476-undo.sql");
    let before = catalog(&pool).await;
    let in_ledger = "SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 479)";
    for ledger in [false, true] {
        if ledger {
            sqlx::query(
                "INSERT INTO _sqlx_migrations \
                        (version, description, success, checksum, execution_time) \
                 VALUES (479, 'stand-in', true, '\\x00', 0)",
            )
            .execute(&pool)
            .await
            .expect("479's ledger row");
        }
        let there: bool = sqlx::query_scalar(in_ledger)
            .fetch_one(&pool)
            .await
            .expect("ledger");
        assert_eq!(there, ledger, "CALIBRATION: the ledger row");
        let mut conn = pool.acquire().await.expect("conn");
        let e = sqlx::raw_sql(&undo)
            .execute(&mut *conn)
            .await
            .expect_err("479 is in place");
        let db = e.as_database_error().expect("a database refusal");
        assert_eq!(db.code().as_deref(), Some("55000"), "{db}");
        assert!(
            db.message()
                .contains("Run 479-undo.sql first; nothing was changed"),
            "{db}"
        );
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        assert_eq!(catalog(&pool).await, before, "nothing was changed");
    }
    sqlx::query("DROP FUNCTION public.epigraph_share_lock_set(uuid[], uuid, boolean)")
        .execute(&pool)
        .await
        .expect("479 undone, its ledger row left");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("then it applies");
    assert_eq!(catalog(&pool).await, below, "the catalog below 476");
}

/// A merge that has not committed when the undo starts is waited for, and then
/// refuses it.
#[sqlx::test(migrations = false)]
async fn the_476_undo_waits_for_a_merge_in_progress(pool: PgPool) {
    migrate(&pool, &up_to(476)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-undow").await;
    public_author(&pool, "aw-undow-pub", Some(ORCID), "Ada X").await;
    let d = doc(&pool, a, ga, "aw-undow-1", Some(ORCID), "Ada Invented").await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT set_config('epigraph.group_ids', $1, true)")
        .bind(ga.to_string())
        .execute(&mut *tx)
        .await
        .expect("groups");
    stamp(&mut tx, &pool, a).await;
    sqlx::query("SELECT * FROM public.epigraph_publicize_claims($1, 'open it up')")
        .bind(vec![d.claim])
        .execute(&mut *tx)
        .await
        .expect("publicize");
    let undo = repo_file("docs/runbooks/476-undo.sql");
    let run = sqlx::raw_sql(&undo).execute(&pool);
    tokio::pin!(run);
    tokio::select! {
        r = &mut run => panic!("the undo did not wait: {r:?}"),
        () = waiting(&pool) => {}
    }
    tx.commit().await.expect("commit");
    let err = run.await.expect_err("the merge is live");
    assert!(format!("{err:?}").contains("not reverted"), "{err:?}");
    assert!(merged_into(&pool, &[ga], d.node).await.is_some());
}

/// 406's undo drops the function 476 re-stated, so it refuses, changing
/// nothing, while 476 is applied.
#[sqlx::test(migrations = "../../migrations")]
async fn the_406_undo_refuses_while_476_is_applied(pool: PgPool) {
    // As if 475 were undone: 406's asks for that one first.
    sqlx::query("ALTER FUNCTION public.epigraph_agents_narrowing_guard() RENAME TO away")
        .execute(&pool)
        .await
        .expect("rename");
    let before = catalog(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let err = sqlx::raw_sql(&repo_file("docs/runbooks/406-undo.sql"))
        .execute(&mut *conn)
        .await
        .expect_err("476 is applied");
    assert!(format!("{err:?}").contains("476-undo.sql"), "{err:?}");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    assert_eq!(catalog(&pool).await, before);
}

// ===========================================================================
// 9. Migration 503: the reasons are codes, and a merge closes authorships only
// ===========================================================================

const MIGRATION_503: &str = "migrations/503_author_merge_reason_codes.sql";
const UNDO_503: &str = "docs/runbooks/503-undo.sql";

/// 476's state with 503 on it and nothing between.
async fn at_503(pool: &PgPool) {
    sqlx::raw_sql(&format!("BEGIN; {} COMMIT;", repo_file(MIGRATION_503)))
        .execute(pool)
        .await
        .expect("503 applies on 476");
}

async fn reasons(pool: &PgPool, verb: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT unnest(public.epigraph_author_merge_reasons($1))")
        .bind(verb)
        .fetch_all(pool)
        .await
        .expect("codes")
}

/// Merge records and marks, whole.
async fn merge_rows(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array( \
                (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.seq) FROM agent_merges m), \
                (SELECT jsonb_agg(to_jsonb(k) ORDER BY k.id) FROM agent_kept_distinct k))",
    )
    .fetch_one(pool)
    .await
    .expect("merge records")
}

/// `verb` ("merge" or "undo") with `reason` on the pair or the merge.
async fn with_reason(
    pool: &PgPool,
    verb: &str,
    ids: (Uuid, Uuid),
    reason: Option<&str>,
) -> Result<(), String> {
    let sql = if verb == "merge" {
        "SELECT public.epigraph_merge_authors($1, $2, $3)::text"
    } else {
        "SELECT public.epigraph_revert_agent_merge($1, $3)::text WHERE $2::uuid IS NOT NULL"
    };
    sqlx::query(sql)
        .bind(ids.0)
        .bind(ids.1)
        .bind(reason)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|e| {
            let db = e.as_database_error().expect("a database refusal");
            assert_eq!(db.code().as_deref(), Some("22023"), "{db}");
            db.message().to_string()
        })
}

/// A merge and its undo take a code of their own list and refuse anything
/// else, naming the codes, repeating nothing of what was given and changing
/// nothing. Each code is taken, and it is what the merge record, the mark and
/// both events hold. Mutation: either check removed, or its list exchanged for
/// the other verb's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_and_its_undo_take_a_code(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-code").await;
    let s = public_author(&pool, "aw-code-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-code-1", Some(ORCID), "A. Invented").await;
    let n = d.node;
    let (merges, undos) = (reasons(&pool, "merge").await, reasons(&pool, "undo").await);
    assert!(!merges.is_empty() && !undos.is_empty());
    assert!(merges.iter().all(|c| !undos.contains(c)));
    let refused = |verb: &'static str, ids: (Uuid, Uuid), codes: Vec<String>, other: String| {
        let pool = pool.clone();
        async move {
            let before = merge_rows(&pool).await;
            let padded = format!(" {}", codes[0]);
            for given in [
                None,
                Some(""),
                Some("  "),
                Some("as Bo Farrant told us"),
                Some(&other),
                Some(&padded),
            ] {
                let e = with_reason(&pool, verb, ids, given)
                    .await
                    .expect_err("not a code");
                assert!(
                    e.starts_with("AGM02: ") && e.contains(&codes.join(", ")),
                    "{e}"
                );
                assert!(!e.contains("Farrant") && !e.contains(&other), "{e}");
            }
            assert_eq!(merge_rows(&pool).await, before, "nothing was changed");
        }
    };
    for (i, code) in merges.iter().enumerate() {
        refused("merge", (s, n), merges.clone(), undos[0].clone()).await;
        with_reason(&pool, "merge", (s, n), Some(code))
            .await
            .expect("a merge code");
        let m = live_merge(&pool, n).await;
        refused("undo", (m, m), undos.clone(), merges[0].clone()).await;
        let undo = &undos[i % undos.len()];
        with_reason(&pool, "undo", (m, m), Some(undo))
            .await
            .expect("an undo code");
        let held: (String, String, String) = sqlx::query_as(
            "SELECT m.reason, m.revert_reason, k.reason FROM agent_merges m \
               JOIN agent_kept_distinct k ON k.from_merge = m.id WHERE m.id = $1",
        )
        .bind(m)
        .fetch_one(&pool)
        .await
        .expect("record");
        assert_eq!(held, (code.clone(), undo.clone(), undo.clone()));
        let merged = events(&pool, "author.merged").await;
        let reverted = events(&pool, "author.merge_reverted").await;
        assert_eq!(merged.last().expect("event")["reason"], json!(code));
        assert_eq!(reverted.last().expect("event")["reason"], json!(undo));
    }
    // The undo codes the loop above did not reach.
    for undo in undos.iter().skip(merges.len()) {
        merge_named(&pool, s, n).await.expect("merge");
        let m = live_merge(&pool, n).await;
        with_reason(&pool, "undo", (m, m), Some(undo))
            .await
            .expect("an undo code");
    }
}

/// The merge a publicize makes is recorded as `same_orcid`. The act's own
/// reason is accepted whatever it says and stays in the act's event. Mutation:
/// store the act's reason in the merge record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_records_its_merge_by_code(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-actcode").await;
    let s = public_author(&pool, "aw-actcode-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-actcode-1", Some(ORCID), "Ada Invented").await;
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(s)));
    let reason: String = sqlx::query_scalar("SELECT reason FROM agent_merges")
        .fetch_one(&pool)
        .await
        .expect("one merge");
    assert_eq!(reason, "same_orcid");
    assert!(reasons(&pool, "merge").await.contains(&reason));
    let widened = events(&pool, "author.widened").await;
    assert_eq!(widened.last().expect("event")["reason"], "open it up");
}

/// The relations of `n` that `s` holds as well, with the dates of each:
/// (affiliation, a relation to a private claim, an authorship said of an
/// organization, and the claim repeated and interpreted by the author).
async fn dated_relations(
    pool: &PgPool,
    who: Uuid,
    org: Uuid,
    claim: Uuid,
    from: &str,
) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for (to, kind, rel) in [
        (org, "agent", "AFFILIATED_WITH"),
        (claim, "claim", "related_to"),
        (org, "agent", "authored"),
    ] {
        let dates = json!({"prov": "affiliation", "from": from});
        ids.push(edge(pool, (who, "agent"), (to, kind), rel, dates).await);
    }
    for rel in ["AMPLIFIED_BY", "interpreted_by"] {
        let dates = json!({ "from": from });
        ids.push(edge(pool, (claim, "claim"), (who, "agent"), rel, dates).await);
    }
    ids
}

async fn in_force(pool: &PgPool, ids: &[Uuid]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1) AND valid_to IS NULL")
        .bind(ids)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// Two records of one author each name the same organization and the same
/// claim, for different years. A person's merge keeps both of each in force on
/// the survivor and closes the one repeated authorship; the undo puts every
/// edge back as it was. Mutation: 476's `par` (any relation), or any part of
/// 503's authorship test removed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_named_merge_closes_repeated_authorships_only(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-only").await;
    let s = doc(&pool, a, ga, "aw-only-1", None, "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-only-2", None, "A. Invented").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    authored(&pool, s.node, d.paper, a, None, "Ada Invented").await;
    let mut kept = dated_relations(&pool, s.node, org, s.claim, "2001").await;
    kept.extend(dated_relations(&pool, d.node, org, s.claim, "2014").await);
    let before = edges_at(&pool, &[s.node, d.node]).await;

    merge_named(&pool, s.node, d.node).await.expect("merge");
    let merge = live_merge(&pool, d.node).await;
    assert_eq!(
        in_force(&pool, &kept).await,
        10,
        "both of each are in force"
    );
    let on_survivor: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE id = ANY($1) AND $2 IN (source_id, target_id)",
    )
    .bind(&kept)
    .bind(s.node)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(on_survivor, 10);
    let closed: Vec<String> = sqlx::query_scalar(
        "SELECT e.relationship || ' ' || e.target_type FROM agent_merges m, \
                jsonb_object_keys(m.closed_edges) k JOIN edges e ON e.id = k::uuid \
          WHERE m.id = $1",
    )
    .bind(merge)
    .fetch_all(&pool)
    .await
    .expect("closed");
    assert_eq!(closed, ["authored paper"]);

    let out = revert(&pool, merge).await.expect("revert");
    assert_eq!(out["edges_reopened"], 1, "{out}");
    assert_eq!(out["edges_left"], json!([]), "{out}");
    assert_eq!(edges_at(&pool, &[s.node, d.node]).await, before);
}

/// The same for the merge a publicize makes: a relation that both records have
/// to a claim that stays private is kept twice. Mutation: 476's `par`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicize_closes_repeated_authorships_only(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-onlyact").await;
    let s = public_author(&pool, "aw-onlyact-pub", Some(ORCID), "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-onlyact-1", Some(ORCID), "Ada Invented").await;
    let private = fixture::seed_group_claim(&pool, a, ga, "stays private").await;
    let mut kept = Vec::new();
    for (who, year) in [(s, "2001"), (d.node, "2014")] {
        let dates = json!({ "from": year });
        let ends = ((who, "agent"), (private, "claim"));
        kept.push(edge(&pool, ends.0, ends.1, "related_to", dates).await);
    }
    let r = publicize(&pool, a, &[d.claim]).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(s)));
    assert_eq!(in_force(&pool, &kept).await, 2);
}

/// A merge recorded before 503 keeps its text and every row it closed when 503
/// is applied, and is undone with a code: what it closed then is restored,
/// other relations included. Mutation: a CHECK of the codes on `agent_merges`,
/// NOT VALID as well.
#[sqlx::test(migrations = false)]
async fn a_merge_from_before_503_keeps_its_text_and_reverts(pool: PgPool) {
    migrate(&pool, &up_to(476)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-old").await;
    let s = doc(&pool, a, ga, "aw-old-1", None, "Ada Invented").await;
    let d = doc(&pool, a, ga, "aw-old-2", None, "A. Invented").await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let mut both = dated_relations(&pool, s.node, org, s.claim, "2001").await;
    both.extend(dated_relations(&pool, d.node, org, s.claim, "2014").await);
    let before = edges_at(&pool, &[s.node, d.node]).await;
    with_reason(&pool, "merge", (s.node, d.node), Some("as they told us"))
        .await
        .expect("476 takes a text");
    assert_eq!(
        in_force(&pool, &both).await,
        5,
        "CALIBRATION: 476 closes one of each"
    );
    let rows = merge_rows(&pool).await;

    migrate(&pool, &up_to(i64::MAX)).await;
    assert_eq!(merge_rows(&pool).await, rows);
    let m = live_merge(&pool, d.node).await;
    revert(&pool, m).await.expect("revert");
    assert_eq!(edges_at(&pool, &[s.node, d.node]).await, before);
    let reasons: (String, String) =
        sqlx::query_as("SELECT reason, revert_reason FROM agent_merges WHERE id = $1")
            .bind(m)
            .fetch_one(&pool)
            .await
            .expect("record");
    assert_eq!(
        reasons,
        ("as they told us".into(), "different_people".into())
    );
    // A person joins them again, which updates the mark.
    merge_named(&pool, s.node, d.node).await.expect("again");
}

/// Run `sql` on its own connection; it must refuse with 55000 and `why`, and
/// leave the catalog as it was.
async fn refuses(pool: &PgPool, sql: &str, why: &str) {
    let before = catalog(pool).await;
    let mut conn = pool.acquire().await.expect("conn").detach();
    let e = sqlx::raw_sql(sql)
        .execute(&mut conn)
        .await
        .expect_err("a refusal");
    let db = e.as_database_error().expect("a database refusal");
    assert_eq!(db.code().as_deref(), Some("55000"), "{db}");
    assert!(db.message().contains(why), "{why}: {db}");
    drop(conn);
    assert_eq!(catalog(pool).await, before);
}

/// 503's undo returns the catalog to what it was below 503, a second run
/// changes nothing, and 476's undo refuses until it has run. Without 476's
/// functions 503's undo refuses and creates none. Mutation: a character of a
/// restored body edited, the DROP or the check in either undo removed.
#[sqlx::test(migrations = false)]
async fn the_503_undo_returns_the_catalog_below_503(pool: PgPool) {
    migrate(&pool, &up_to(476)).await;
    let before = catalog(&pool).await;
    at_503(&pool).await;
    assert_eq!(
        catalog(&pool).await.difference(&before).count(),
        5,
        "CALIBRATION: four functions re-stated and one new"
    );
    let undo_476 = repo_file("docs/runbooks/476-undo.sql");
    refuses(
        &pool,
        &undo_476,
        "Run 503-undo.sql first; nothing was changed",
    )
    .await;
    let undo = repo_file(UNDO_503);
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            catalog(&pool)
                .await
                .symmetric_difference(&before)
                .collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 503"
        );
    }
    at_503(&pool).await;
    sqlx::raw_sql(&undo).execute(&pool).await.expect("again");
    sqlx::raw_sql(&undo_476)
        .execute(&pool)
        .await
        .expect("then 476's undo applies");
    refuses(&pool, &undo, "Nothing was changed").await;
}

/// 503 and its undo change nothing over a body they do not know.
#[sqlx::test(migrations = false)]
async fn migration_503_and_its_undo_refuse_a_later_body(pool: PgPool) {
    migrate(&pool, &up_to(476)).await;
    let other = "CREATE OR REPLACE FUNCTION public.epigraph_merge_authors( \
                     p_canonical uuid, p_duplicate uuid, p_reason text) RETURNS uuid \
                 LANGUAGE sql AS 'SELECT p_canonical'";
    let migration = format!("BEGIN; {}", repo_file(MIGRATION_503));
    sqlx::raw_sql(other).execute(&pool).await.expect("another");
    refuses(
        &pool,
        &migration,
        "epigraph_merge_authors(uuid, uuid, text)",
    )
    .await;
    refuses(
        &pool,
        &repo_file(UNDO_503),
        "epigraph_merge_authors(uuid, uuid, text)",
    )
    .await;
}

/// `same_orcid` states a fact, so it is taken only for two records that both
/// carry the same recorded ORCID; any other pair is refused and nothing is
/// written. Another code joins such a pair. Mutation: the check removed, or
/// made on the union of the two records' ORCIDs.
#[sqlx::test(migrations = "../../migrations")]
async fn same_orcid_needs_the_orcid_on_both_records(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-same").await;
    let without = public_author(&pool, "aw-same-p0", None, "Ada Invented").await;
    let with = public_author(&pool, "aw-same-p1", Some(ORCID), "Ada Invented").await;
    let d0 = doc(&pool, a, ga, "aw-same-d0", None, "A. Invented").await;
    let d1 = doc(&pool, a, ga, "aw-same-d1", Some(ORCID), "A Invented").await;
    let d2 = doc(&pool, a, ga, "aw-same-d2", Some(OTHER_ORCID), "Bo Invented").await;
    let all = [without, with, d0.node, d1.node, d2.node];
    let before = (edges_at(&pool, &all).await, merge_rows(&pool).await);
    for (canonical, duplicate, why) in [
        (without, d0.node, "AGM02: the reason same_orcid needs"),
        (with, d0.node, "AGM02: the reason same_orcid needs"),
        (without, d1.node, "AGM02: the reason same_orcid needs"),
        (with, d2.node, "(conflicting_orcid)"),
    ] {
        let e = with_reason(&pool, "merge", (canonical, duplicate), Some("same_orcid"))
            .await
            .expect_err(why);
        assert!(e.contains(why), "{why}: {e}");
    }
    assert_eq!(
        (edges_at(&pool, &all).await, merge_rows(&pool).await),
        before
    );
    with_reason(&pool, "merge", (with, d1.node), Some("same_orcid"))
        .await
        .expect("both carry it");
    let orcid: Option<String> = sqlx::query_scalar("SELECT orcid FROM agent_merges")
        .fetch_one(&pool)
        .await
        .expect("one merge");
    assert_eq!(orcid.as_deref(), Some(ORCID));
    with_reason(&pool, "merge", (with, d0.node), Some("author_confirmed"))
        .await
        .expect("a person's word needs no ORCID");
}

// ===========================================================================
// 10. Undoing one of several merges into one node (503)
// ===========================================================================

/// The act that merges the records of a [`Trio`].
#[derive(Clone, Copy, PartialEq)]
enum By {
    Publicize,
    Share,
}

/// Three records (`.0`) of one author, each credited on one document by an
/// edge (`.1`), and the record they are merged into, which is not.
struct Trio {
    into: Uuid,
    paper: Uuid,
    claim: Uuid,
    of: Vec<(Uuid, Uuid)>,
}

impl Trio {
    fn nodes(&self) -> Vec<Uuid> {
        let mut ids = vec![self.into];
        ids.extend(self.of.iter().map(|r| r.0));
        ids
    }
}

async fn credit_edge(pool: &PgPool, node: Uuid, paper: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 AND relationship = 'authored'",
    )
    .bind(node)
    .bind(paper)
    .fetch_one(pool)
    .await
    .expect("one credit")
}

async fn trio(pool: &PgPool, a: Uuid, ga: Uuid, into: Uuid, orcid: Option<&str>) -> Trio {
    let d = doc(pool, a, ga, "aw-trio", orcid, "Ada Invented").await;
    let mut of = vec![(d.node, credit_edge(pool, d.node, d.paper).await)];
    for name in ["A. Invented", "A Invented"] {
        let n = node(pool, Some(ga), name, name).await;
        of.push((n, authored(pool, n, d.paper, a, orcid, name).await));
    }
    Trio {
        into,
        paper: d.paper,
        claim: d.claim,
        of,
    }
}

/// The edges by which `node` is credited on `paper` and which are in force.
async fn credits(pool: &PgPool, node: Uuid, paper: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'authored' AND (valid_to IS NULL OR valid_to > now()) ORDER BY id",
    )
    .bind(node)
    .bind(paper)
    .fetch_all(pool)
    .await
    .expect("credits")
}

/// Undo the merges of `t` (merged in the order of `t.of`) in `order`. At every
/// step the survivor has one credit while any record is still merged into it
/// and none after, every record given back has its own, and the report names
/// the one edge reopened for the survivor, or none.
async fn undo_in(pool: &PgPool, t: &Trio, order: &[usize]) {
    let mut merged: Vec<usize> = (0..t.of.len()).collect();
    let mut holder = 0;
    assert_eq!(credits(pool, t.into, t.paper).await, [t.of[0].1]);
    for &i in order {
        let (gone, edge) = t.of[i];
        let out = revert(pool, live_merge(pool, gone).await)
            .await
            .expect("undo");
        merged.retain(|m| *m != i);
        let mut want = json!([]);
        if holder == i {
            if let Some(&next) = merged.first() {
                let (agent, reopened) = t.of[next];
                want = json!([{
                    "edge_id": reopened, "agent_id": agent, "in_place_of": edge,
                    "merge_id": live_merge(pool, agent).await,
                }]);
                holder = next;
            }
        }
        assert_eq!(out["reopened_for_survivor"], want, "{order:?} {i}: {out}");
        assert_eq!(out["edges_left"], json!([]), "{out}");
        let left: Vec<Uuid> = merged.first().map(|_| t.of[holder].1).into_iter().collect();
        assert_eq!(
            credits(pool, t.into, t.paper).await,
            left,
            "{order:?}: the survivor after {i}"
        );
        for (j, (n, e)) in t.of.iter().enumerate() {
            let own = if merged.contains(&j) {
                vec![]
            } else {
                vec![*e]
            };
            assert_eq!(credits(pool, *n, t.paper).await, own, "{order:?}: {j}");
        }
        let logged = events(pool, "author.merge_reverted").await;
        assert_eq!(
            logged.last().expect("event")["reopened_for_survivor"],
            want,
            "the event says it too"
        );
    }
}

/// Three records merged by name, undone in every order, and merged again after
/// each: credit is neither lost nor doubled on the way, and at the end every
/// edge is as it was. Mutation: the step removed; every closed edge reopened
/// instead of one; the held edges read after they went back.
#[sqlx::test(migrations = "../../migrations")]
async fn named_merges_undone_in_any_order_keep_the_credit(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-order").await;
    let s = doc(&pool, a, ga, "aw-order-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let before = edges_at(&pool, &t.nodes()).await;
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        for (n, _) in &t.of {
            merge_named(&pool, t.into, *n).await.expect("merge");
        }
        undo_in(&pool, &t, &order).await;
        assert_eq!(edges_at(&pool, &t.nodes()).await, before, "{order:?}");
    }
}

/// The same where one act merged the three. An undo does not take back the act:
/// after a share the claim and the document stay the team's, so the edges to
/// them, still of the group, name the team as co-owner, as an edge written now
/// does. All else is as it was.
async fn an_acts_merges_undone(pool: &PgPool, by: By, order: &[usize]) {
    let (a, ga) = fixture::seed_human_operator(pool, "aw-acts").await;
    let (team, into) = if by == By::Share {
        let team = team_of(pool, a).await;
        let d = doc(pool, a, team, "aw-acts-team", Some(ORCID), "Ada I.").await;
        (Some(team), d.node)
    } else {
        let s = public_author(pool, "aw-acts-pub", Some(ORCID), "Ada I.").await;
        (None, s)
    };
    let mut t = trio(pool, a, ga, into, Some(ORCID)).await;
    let mut before = edges_at(pool, &t.nodes()).await;
    let r = act(pool, a, &[t.claim], team).await;
    for (n, _) in &t.of {
        assert_eq!(outcome(&r, *n), ("merged".into(), None, Some(into)));
    }
    // An act goes by agent id.
    t.of.sort();
    undo_in(pool, &t, order).await;
    let after = edges_at(pool, &t.nodes()).await;
    if let Some(team) = team {
        for e in before.as_object_mut().expect("object").values_mut() {
            if e["target_id"] == json!(t.paper) || e["target_id"] == json!(t.claim) {
                e["co_owner_group_id"] = json!(team);
            }
        }
        let (n, returned) = t.of[0];
        let new = authored(pool, n, t.paper, a, Some(ORCID), "Ada I.").await;
        let edges = edges_at(pool, &[n]).await;
        for k in ["visibility", "owner_group_id", "co_owner_group_id"] {
            assert_eq!(
                edges[returned.to_string()][k],
                edges[new.to_string()][k],
                "{k}"
            );
        }
    }
    assert_eq!(after, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_publicizes_merges_undone_oldest_first_keep_the_credit(pool: PgPool) {
    an_acts_merges_undone(&pool, By::Publicize, &[0, 1, 2]).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_publicizes_merges_undone_latest_first_keep_the_credit(pool: PgPool) {
    an_acts_merges_undone(&pool, By::Publicize, &[2, 1, 0]).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_shares_merges_undone_oldest_first_keep_the_credit(pool: PgPool) {
    an_acts_merges_undone(&pool, By::Share, &[0, 1, 2]).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_shares_merges_undone_latest_first_keep_the_credit(pool: PgPool) {
    an_acts_merges_undone(&pool, By::Share, &[2, 1, 0]).await;
}

/// Merge the first two of a trio by name and undo the first, with `between`
/// (a statement and the edge it is for) run before the undo: what the undo
/// reopened, and the credits the survivor then has.
async fn undo_first_after(
    pool: &PgPool,
    t: &Trio,
    between: Option<(&str, Uuid)>,
) -> (Value, Vec<Uuid>) {
    for (n, _) in &t.of[..2] {
        merge_named(pool, t.into, *n).await.expect("merge");
    }
    if let Some((sql, on)) = between {
        sqlx::query(sql).bind(on).execute(pool).await.expect(sql);
    }
    let out = revert(pool, live_merge(pool, t.of[0].0).await)
        .await
        .expect("undo");
    (
        out["reopened_for_survivor"].clone(),
        credits(pool, t.into, t.paper).await,
    )
}

/// The survivor is credited itself, before the merges or since: nothing is
/// missing after an undo, so nothing is reopened. Mutation: the test for an
/// edge in force removed (caught by the credit written since).
async fn an_own_credit_is_enough(pool: &PgPool, since: bool) {
    let (a, ga) = fixture::seed_human_operator(pool, "aw-own").await;
    let s = doc(pool, a, ga, "aw-own-s", None, "Ada I.").await;
    let t = trio(pool, a, ga, s.node, None).await;
    let before = edges_at(pool, &t.nodes()).await;
    let mut own = Uuid::nil();
    if !since {
        own = authored(pool, s.node, t.paper, a, None, "Ada I.").await;
    }
    for (n, _) in &t.of[..2] {
        merge_named(pool, t.into, *n).await.expect("merge");
    }
    if since {
        own = authored(pool, s.node, t.paper, a, None, "Ada I.").await;
    }
    for (n, _) in &t.of[..2] {
        let out = revert(pool, live_merge(pool, *n).await)
            .await
            .expect("undo");
        assert_eq!(out["reopened_for_survivor"], json!([]), "{out}");
        assert_eq!(credits(pool, t.into, t.paper).await, [own]);
    }
    let mut after = edges_at(pool, &t.nodes()).await;
    after
        .as_object_mut()
        .expect("object")
        .remove(&own.to_string());
    assert_eq!(after, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_reopens_nothing_beside_the_survivors_own_credit(pool: PgPool) {
    an_own_credit_is_enough(&pool, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_reopens_nothing_beside_a_credit_written_since(pool: PgPool) {
    an_own_credit_is_enough(&pool, true).await;
}

/// The credit was retracted on the survivor after the merges: an undo does not
/// bring it back by another record's edge. Mutation: the test that the moved
/// edge is in force removed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_does_not_give_back_a_retracted_credit(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-retr").await;
    let s = doc(&pool, a, ga, "aw-retr-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let retract = "UPDATE edges SET valid_to = now() WHERE id = $1";
    let got = undo_first_after(&pool, &t, Some((retract, t.of[0].1))).await;
    assert_eq!(got, (json!([]), vec![]));
}

/// A second record's credit written by another ingest was never closed, so it
/// is no repeat to reopen, and one that ends at a date gets that date back.
/// Mutation: NULL instead of the recorded end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reopened_credit_has_the_end_it_had(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-end").await;
    let (b, _) = fixture::seed_human_operator(&pool, "aw-end-b").await;
    let s = doc(&pool, a, ga, "aw-end-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let other = authored(&pool, t.of[1].0, t.paper, b, None, "A. Invented").await;
    sqlx::query("UPDATE edges SET valid_to = '2999-01-01T00:00:00Z' WHERE id = $1")
        .bind(t.of[1].1)
        .execute(&pool)
        .await
        .expect("an end");
    let before = edges_at(&pool, &t.nodes()).await;
    let (reopened, left) = undo_first_after(&pool, &t, None).await;
    assert_eq!(reopened[0]["edge_id"], json!(t.of[1].1), "{reopened}");
    assert_eq!(reopened.as_array().expect("array").len(), 1);
    let mut want = vec![t.of[1].1, other];
    want.sort();
    assert_eq!(left, want);
    let end: bool =
        sqlx::query_scalar("SELECT valid_to = '2999-01-01T00:00:00Z' FROM edges WHERE id = $1")
            .bind(t.of[1].1)
            .fetch_one(&pool)
            .await
            .expect("end");
    assert!(end, "the end it had before the merge");
    revert(&pool, live_merge(&pool, t.of[1].0).await)
        .await
        .expect("undo");
    assert_eq!(edges_at(&pool, &t.nodes()).await, before);
}

/// The two edges said the same when the second was closed, and the document was
/// published since: the first is declared private and stayed so, the second
/// opened. The survivor still keeps the credit. Mutation: ask for the same
/// readers.
#[sqlx::test(migrations = "../../migrations")]
async fn a_credit_whose_readers_changed_since_is_kept(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-decl").await;
    let s = doc(&pool, a, ga, "aw-decl-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, declared_owner_group_id = $2 \
          WHERE id = $1",
    )
    .bind(t.of[0].1)
    .bind(ga)
    .execute(&pool)
    .await
    .expect("declare");
    for (n, _) in &t.of[..2] {
        merge_named(&pool, t.into, *n).await.expect("merge");
    }
    assert_eq!(credits(&pool, t.into, t.paper).await, [t.of[0].1]);
    publicize(&pool, a, &[t.claim]).await;
    let edges = [t.of[0].1, t.of[1].1];
    assert_eq!(
        reads(&pool, &[], "edges", &edges).await,
        1,
        "CALIBRATION: one of the two opened"
    );
    let out = revert(&pool, live_merge(&pool, t.of[0].0).await)
        .await
        .expect("undo");
    assert_eq!(
        out["reopened_for_survivor"][0]["edge_id"],
        json!(t.of[1].1),
        "{out}"
    );
    assert_eq!(credits(&pool, t.into, t.paper).await, [t.of[1].1]);
}

/// Merges made at 476 with a text, which closed a repeated affiliation as well,
/// are undone at 503: the survivor keeps one of each.
#[sqlx::test(migrations = false)]
async fn merges_from_before_503_undone_after_it_keep_the_credit(pool: PgPool) {
    migrate(&pool, &up_to(476)).await;
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-prior").await;
    let s = doc(&pool, a, ga, "aw-prior-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let org = organization(&pool, Some(ga), "wexcombe_institute").await;
    let mut affiliations = Vec::new();
    for (n, _) in &t.of[..2] {
        let ends = ((*n, "agent"), (org, "agent"));
        affiliations.push(edge(&pool, ends.0, ends.1, "AFFILIATED_WITH", json!({})).await);
    }
    let before = edges_at(&pool, &t.nodes()).await;
    for (n, _) in &t.of[..2] {
        with_reason(&pool, "merge", (t.into, *n), Some("as they told us"))
            .await
            .expect("476 takes a text");
    }
    assert_eq!(in_force(&pool, &affiliations).await, 1, "CALIBRATION");
    migrate(&pool, &up_to(i64::MAX)).await;
    let out = revert(&pool, live_merge(&pool, t.of[0].0).await)
        .await
        .expect("undo");
    let mut got: Vec<Uuid> = out["reopened_for_survivor"]
        .as_array()
        .expect("array")
        .iter()
        .map(|r| r["edge_id"].as_str().expect("id").parse().expect("uuid"))
        .collect();
    got.sort();
    let mut want = vec![t.of[1].1, affiliations[1]];
    want.sort();
    assert_eq!(got, want, "{out}");
    assert_eq!(credits(&pool, t.into, t.paper).await, [t.of[1].1]);
    revert(&pool, live_merge(&pool, t.of[1].0).await)
        .await
        .expect("undo");
    assert_eq!(edges_at(&pool, &t.nodes()).await, before);
}

/// Every column of every edge, by id.
async fn all_edges(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT COALESCE(jsonb_object_agg(e.id::text, to_jsonb(e)), '{}'::jsonb) FROM edges e",
    )
    .fetch_one(pool)
    .await
    .expect("edges")
}

/// A credit was retracted before the last merge: that merge and its undo leave
/// everything as they found it. A repeat of the retracted credit, closed by an
/// earlier merge, stays closed. `own`: the retracted credit was the survivor's,
/// not brought by a merge. Mutation: a repeat closed by any other standing
/// merge is taken, not a later one's.
async fn a_retracted_credit_stays_so(pool: &PgPool, own: bool) {
    let (a, ga) = fixture::seed_human_operator(pool, "aw-gone").await;
    let s = doc(pool, a, ga, "aw-gone-s", None, "Ada I.").await;
    let t = trio(pool, a, ga, s.node, None).await;
    let into = if own { t.of[0].0 } else { t.into };
    for (n, _) in t.of[..2].iter().filter(|r| r.0 != into) {
        merge_named(pool, into, *n).await.expect("merge");
    }
    assert_eq!(credits(pool, into, t.paper).await, [t.of[0].1]);
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(t.of[0].1)
        .execute(pool)
        .await
        .expect("retract");
    let before = all_edges(pool).await;
    merge_named(pool, into, t.of[2].0).await.expect("merge");
    assert_eq!(credits(pool, into, t.paper).await, [t.of[2].1]);
    let out = revert(pool, live_merge(pool, t.of[2].0).await)
        .await
        .expect("undo");
    assert_eq!(out["reopened_for_survivor"], json!([]), "{out}");
    assert_eq!(all_edges(pool).await, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_later_merge_undone_does_not_bring_back_a_retracted_credit(pool: PgPool) {
    a_retracted_credit_stays_so(&pool, false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_later_merge_undone_does_not_bring_back_the_survivors_retracted_credit(pool: PgPool) {
    a_retracted_credit_stays_so(&pool, true).await;
}

async fn link(pool: &PgPool, record: Uuid, person: Uuid) {
    sqlx::query(
        "INSERT INTO agent_identity_links (ingest_agent_id, human_agent_id, approved_by, reason) \
         VALUES ($1, $2, $2, 'seeded')",
    )
    .bind(record)
    .bind(person)
    .execute(pool)
    .await
    .expect("link");
}

/// Which of `ids` have a live identity link, in the order of `ids`.
async fn linked(pool: &PgPool, ids: &[Uuid]) -> Vec<bool> {
    let live: Vec<Uuid> = sqlx::query_scalar(
        "SELECT ingest_agent_id FROM agent_identity_links \
          WHERE ingest_agent_id = ANY($1) AND revoked_at IS NULL",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .expect("links");
    ids.iter().map(|i| live.contains(i)).collect()
}

/// Two records linked to one person merge into one that is not. The survivor is
/// linked while either is merged into it, in both undo orders, and each record
/// ends with its own link. Mutation: the later record's link is not moved, or
/// its merge does not record it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_identity_link_stays_until_the_last_undo(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-lk").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-lk-h").await;
    let s = doc(&pool, a, ga, "aw-lk-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let (b, d) = (t.of[0].0, t.of[1].0);
    link(&pool, b, h).await;
    link(&pool, d, h).await;
    let ids = [t.into, b, d];
    for first in [b, d] {
        for n in [b, d] {
            merge_named(&pool, t.into, n).await.expect("merge");
        }
        assert_eq!(linked(&pool, &ids).await, [true, false, true]);
        let other = live_merge(&pool, d).await;
        let out = revert(&pool, live_merge(&pool, first).await)
            .await
            .expect("undo");
        let moved = out["links_for_survivor"].as_array().expect("array");
        if first == b {
            assert_eq!(moved.len(), 1, "{out}");
            assert_eq!(moved[0]["merge_id"], json!(other), "{out}");
            assert_eq!(moved[0]["agent_id"], json!(d), "{out}");
            assert_eq!(linked(&pool, &ids).await, [true, true, false]);
        } else {
            assert!(moved.is_empty(), "{out}");
            assert_eq!(linked(&pool, &ids).await, [true, false, true]);
        }
        let last = if first == b { d } else { b };
        revert(&pool, live_merge(&pool, last).await)
            .await
            .expect("undo");
        assert_eq!(linked(&pool, &ids).await, [false, true, true]);
    }
}

/// The survivor's own link was ended before the last merge: undoing that merge
/// does not give it one from a record merged earlier. Mutation: any other
/// standing merge's link is taken, not a later one's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ended_identity_link_is_not_given_back(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-le").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-le-h").await;
    let s = doc(&pool, a, ga, "aw-le-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let (b, d) = (t.of[0].0, t.of[1].0);
    for n in [t.into, b, d] {
        link(&pool, n, h).await;
    }
    merge_named(&pool, t.into, b).await.expect("merge");
    sqlx::query(
        "UPDATE agent_identity_links SET revoked_at = now(), revoked_by = $2, \
                revoke_reason = 'not this person' \
          WHERE ingest_agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(t.into)
    .bind(h)
    .execute(&pool)
    .await
    .expect("end the link");
    merge_named(&pool, t.into, d).await.expect("merge");
    let ids = [t.into, b, d];
    assert_eq!(linked(&pool, &ids).await, [true, true, false]);
    let out = revert(&pool, live_merge(&pool, d).await)
        .await
        .expect("undo");
    assert_eq!(out["links_for_survivor"], json!([]), "{out}");
    assert_eq!(linked(&pool, &ids).await, [false, true, true]);
}

/// A linked record merges into a second, that into a third, that into a fourth.
/// Each undo hands the link back one step, and the first record ends with it,
/// also where the last merge was made again in between. Mutation: the standing
/// merge's record keeps naming the ended link.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identity_link_goes_back_down_a_chain(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-lc").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-lc-h").await;
    let s = doc(&pool, a, ga, "aw-lc-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let chain = [t.of[0].0, t.of[1].0, t.of[2].0, t.into];
    link(&pool, chain[0], h).await;
    let mut merges = Vec::new();
    for w in chain.windows(2) {
        merges.push(merge_named(&pool, w[1], w[0]).await.expect("merge"));
    }
    assert_eq!(linked(&pool, &chain).await, [false, false, false, true]);
    revert(&pool, merges[2]).await.expect("undo");
    merges[2] = merge_named(&pool, chain[3], chain[2]).await.expect("again");
    for i in (0..3).rev() {
        let out = revert(&pool, merges[i]).await.expect("undo");
        assert_eq!(out["links_restored"], 1, "{out}");
        let renewed = out["merge_links_renewed"].as_array().expect("array");
        let named: Vec<&Value> = renewed.iter().map(|r| &r["merge_id"]).collect();
        let below: Vec<Value> = i
            .checked_sub(1)
            .map(|j| json!(merges[j]))
            .into_iter()
            .collect();
        assert_eq!(named, below.iter().collect::<Vec<_>>(), "{out}");
        let want: Vec<bool> = (0..4).map(|k| k == i).collect();
        assert_eq!(linked(&pool, &chain).await, want, "after undo {i}");
    }
}

/// A fixed sequence of numbers for a seed (xorshift).
struct Draws(u64);

impl Draws {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }
}

/// A credit: the record, its relation, the other end and who ingested it.
type Credit = (Uuid, String, Uuid, String);

/// How many edges in force state each credit of `nodes`.
async fn tally(pool: &PgPool, nodes: &[Uuid]) -> std::collections::BTreeMap<Credit, i64> {
    let rows: Vec<(Uuid, String, Uuid, String, i64)> = sqlx::query_as(
        "SELECT n, relationship, o, who, count(*) \
           FROM (SELECT CASE WHEN source_type = 'agent' THEN source_id ELSE target_id END AS n, \
                        relationship::text, \
                        CASE WHEN source_type = 'agent' THEN target_id ELSE source_id END AS o, \
                        COALESCE(properties -> 'ingest_written' ->> 'by', '') AS who \
                   FROM edges \
                  WHERE (valid_to IS NULL OR valid_to > now()) \
                    AND ((source_type = 'agent' AND source_id = ANY($1)) \
                      OR (target_type = 'agent' AND target_id = ANY($1)))) x \
          GROUP BY 1, 2, 3, 4",
    )
    .bind(nodes)
    .fetch_all(pool)
    .await
    .expect("tally");
    rows.into_iter()
        .map(|(n, rel, o, who, c)| ((n, rel, o, who), c))
        .collect()
}

/// Random merges and undos of five records, by fixed seeds: chains, merges made
/// again, two ingesting principals, edges from and to a record, identity links
/// to one person. After every step each record not merged away has one edge in
/// force per credit of the records it stands for, and a link if one of them had
/// one; after the last undo every edge and link is as it was. Mutation: either
/// step for the survivor removed, or every closed repeat reopened.
#[sqlx::test(migrations = "../../migrations")]
async fn random_merges_and_undos_neither_lose_nor_double(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-walk-a").await;
    let (b, _) = fixture::seed_human_operator(&pool, "aw-walk-b").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-walk-h").await;
    let (mut chained, mut reopened, mut handed, mut renewed) = (0, 0, 0, 0);
    // Seeds whose walks reach every case counted below.
    for seed in [12_u64, 17, 24, 25] {
        let mut draw = Draws(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut nodes = Vec::new();
        for i in 0..5 {
            let n = node(
                &pool,
                Some(ga),
                &format!("N{seed} {i}"),
                &format!("{seed}-{i}"),
            )
            .await;
            if draw.below(3) == 0 {
                link(&pool, n, h).await;
            }
            nodes.push(n);
        }
        for p in 0..2 {
            let work = paper(&pool, &format!("10.5555/aw-walk-{seed}-{p}"), "group", ga).await;
            let claim = fixture::seed_group_claim(&pool, a, ga, &format!("walk {seed} {p}")).await;
            for n in &nodes {
                if draw.below(3) > 0 {
                    let by = if draw.below(4) == 0 { b } else { a };
                    authored(&pool, *n, work, by, None, "x y").await;
                    let ends = ((claim, "claim"), (*n, "agent"));
                    edge(
                        &pool,
                        ends.0,
                        ends.1,
                        "ATTRIBUTED_TO",
                        json!({"role": "author"}),
                    )
                    .await;
                }
            }
        }
        let before = all_edges(&pool).await;
        let own = tally(&pool, &nodes).await;
        let had = linked(&pool, &nodes).await;
        // The merges that stand: (merge, merged, into).
        let mut stand: Vec<(Uuid, Uuid, Uuid)> = Vec::new();
        let mut trace = format!("seed {seed}:");
        let at = |x: Uuid| nodes.iter().position(|n| *n == x).expect("a node");
        for step in 0.. {
            let live: Vec<Uuid> = nodes
                .iter()
                .copied()
                .filter(|n| !stand.iter().any(|s| s.1 == *n))
                .collect();
            let free: Vec<usize> = (0..stand.len())
                .filter(|i| !stand.iter().any(|s| s.1 == stand[*i].2))
                .collect();
            if step >= 16 && free.is_empty() {
                break;
            }
            if step >= 16 || live.len() < 2 || (!free.is_empty() && draw.below(5) < 2) {
                let (m, d, c) = stand.remove(free[draw.below(free.len())]);
                let out = revert(&pool, m).await.expect("undo");
                assert_eq!(out["edges_left"], json!([]), "{trace} {out}");
                reopened += out["reopened_for_survivor"]
                    .as_array()
                    .expect("array")
                    .len();
                handed += out["links_for_survivor"].as_array().expect("array").len();
                renewed += out["merge_links_renewed"].as_array().expect("array").len();
                trace += &format!(" undo {}>{}", at(d), at(c));
            } else {
                let c = live[draw.below(live.len())];
                let rest: Vec<Uuid> = live.into_iter().filter(|n| *n != c).collect();
                let d = rest[draw.below(rest.len())];
                chained += usize::from(stand.iter().any(|s| s.2 == d));
                stand.push((merge_named(&pool, c, d).await.expect("merge"), d, c));
                trace += &format!(" {}>{}", at(d), at(c));
            }
            let root = |mut n: Uuid| {
                while let Some(s) = stand.iter().find(|s| s.1 == n) {
                    n = s.2;
                }
                n
            };
            let want: std::collections::BTreeMap<Credit, i64> = own
                .keys()
                .map(|k| ((root(k.0), k.1.clone(), k.2, k.3.clone()), 1))
                .collect();
            assert_eq!(tally(&pool, &nodes).await, want, "{trace}");
            let now = linked(&pool, &nodes).await;
            for n in nodes.iter().filter(|n| root(**n) == **n) {
                let of = (0..5).any(|i| had[i] && root(nodes[i]) == *n);
                assert_eq!(now[at(*n)], of, "{trace}: the link of {}", at(*n));
            }
        }
        assert_eq!(all_edges(&pool).await, before, "{trace}");
        assert_eq!(linked(&pool, &nodes).await, had, "{trace}");
    }
    assert!(
        chained > 5 && reopened > 2 && handed > 2 && renewed > 5,
        "CALIBRATION: {chained} chained, {reopened} reopened, {handed} links handed over, \
         {renewed} renewed"
    );
}

/// A publicize merges the document into a public one between two author merges
/// and their undos. Every edge follows the document, closed ones too, so the
/// repeat that the later author merge closed is given back on the document that
/// is left, whether the paper merge is undone before the author merges, between
/// them or after.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeat_an_author_merge_closed_follows_a_paper_merge(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-pm").await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "aw-pm-o").await;
    for back_at in 0..3 {
        let tag = format!("aw-pm-{back_at}");
        let s = node(&pool, Some(ga), "Ada I.", &format!("{tag}-s")).await;
        let d = doc(&pool, a, ga, &tag, None, &format!("Ada {tag}")).await;
        let public = paper(&pool, &format!("10.5555/{tag}"), "public", other).await;
        let n = node(&pool, Some(ga), "A. Invented", &format!("{tag}-n")).await;
        let first = credit_edge(&pool, d.node, d.paper).await;
        let second = authored(&pool, n, d.paper, a, None, "A. Invented").await;
        for m in [d.node, n] {
            merge_named(&pool, s, m).await.expect("merge");
        }
        publicize(&pool, a, &[d.claim]).await;
        let papers: Uuid = sqlx::query_scalar(
            "SELECT id FROM paper_merges WHERE merged_paper_id = $1 AND merged_into = $2 \
                AND reverted_at IS NULL",
        )
        .bind(d.paper)
        .bind(public)
        .fetch_one(&pool)
        .await
        .expect("CALIBRATION: the act merged the document");
        let mut at = public;
        for (step, merged) in [Some(d.node), Some(n), None].into_iter().enumerate() {
            if step == back_at {
                sqlx::query("SELECT public.epigraph_revert_paper_merge($1, 'rollback')")
                    .bind(papers)
                    .execute(&pool)
                    .await
                    .expect("undo the paper merge");
                at = d.paper;
            }
            let Some(merged) = merged else { break };
            let out = revert(&pool, live_merge(&pool, merged).await)
                .await
                .expect("undo");
            let (want, kept) = if step == 0 {
                (json!(second), vec![second])
            } else {
                (Value::Null, vec![])
            };
            assert_eq!(out["reopened_for_survivor"][0]["edge_id"], want, "{out}");
            assert_eq!(credits(&pool, s, at).await, kept, "{tag} {step}");
        }
        assert_eq!(credits(&pool, d.node, at).await, [first], "{tag}");
        assert_eq!(credits(&pool, n, at).await, [second], "{tag}");
    }
}

/// Two sessions undo two of three merges into one record at once. The second
/// waits for the first and then goes by what the first left: the credit it
/// reopened, and the link its own merge's record now names. The survivor keeps
/// the third record's credit, and no link is lost, either way round. Mutation:
/// the undo does not lock the survivor.
#[sqlx::test(migrations = "../../migrations")]
async fn two_undos_at_once_lose_nothing(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-two").await;
    let (h, _) = fixture::seed_human_operator(&pool, "aw-two-h").await;
    let s = doc(&pool, a, ga, "aw-two-s", None, "Ada I.").await;
    let t = trio(&pool, a, ga, s.node, None).await;
    let (b, d, (f, last)) = (t.of[0].0, t.of[1].0, t.of[2]);
    let before = all_edges(&pool).await;
    for (first, second, links) in [(b, d, false), (d, b, false), (b, d, true), (d, b, true)] {
        if links && linked(&pool, &[b]).await == [false] {
            link(&pool, b, h).await;
            link(&pool, d, h).await;
        }
        for n in [b, d, f] {
            merge_named(&pool, t.into, n).await.expect("merge");
        }
        let (one, two) = (
            live_merge(&pool, first).await,
            live_merge(&pool, second).await,
        );
        let mut held = pool.begin().await.expect("tx");
        sqlx::query("SELECT public.epigraph_revert_agent_merge($1, 'different_people')")
            .bind(one)
            .execute(&mut *held)
            .await
            .expect("the first undo");
        let undo = revert(&pool, two);
        tokio::pin!(undo);
        tokio::select! {
            r = &mut undo => panic!("the second undo did not wait: {r:?}"),
            () = waiting(&pool) => {}
        }
        held.commit().await.expect("commit");
        let out = undo.await.expect("the second undo");
        assert_eq!(out["links_restored"], i32::from(links), "{out}");
        assert_eq!(credits(&pool, t.into, t.paper).await, [last], "{out}");
        assert_eq!(linked(&pool, &[t.into, b, d]).await, [false, links, links]);
        revert(&pool, live_merge(&pool, f).await)
            .await
            .expect("undo");
        assert_eq!(all_edges(&pool).await, before);
    }
}
