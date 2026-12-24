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
    let (n, report) = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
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
        let out: Vec<String> = sqlx::query_scalar(sql)
            .bind(&ids)
            .bind(team)
            .fetch_all(&mut *conn)
            .await
            .expect("the act on the app role");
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
        (conn, (n, report))
    })
    .await;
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
    assert_eq!(outcome(&r, e.node), kept("identity_link_conflict", Some(s)));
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

/// The team's node of this ORCID from before the ingest recorded ORCIDs has
/// the key and no record: still the same author, and no key is taken twice.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_node_known_by_its_key_alone_is_the_same_author(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "aw-key").await;
    let team = team_of(&pool, a).await;
    let old = node(&pool, Some(team), "A. Invented", ORCID).await;
    let d = doc(&pool, a, ga, "aw-key-doc", Some(ORCID), "Ada Invented").await;
    let r = act(&pool, a, &[d.claim], Some(team)).await;
    assert_eq!(outcome(&r, d.node), ("merged".into(), None, Some(old)));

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

/// An edge whose other end no longer exists refuses every update. It keeps
/// its row where it is, and stops neither a move, a merge nor a revert.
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
    assert_eq!(out["edges_left"], json!([moved]), "{out}");
    assert_eq!(scope_of(&pool, e.node).await, Some(ga));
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

// ===========================================================================
// 6. The undo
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
#[sqlx::test(migrations = "../../migrations")]
async fn the_476_undo_refuses_while_a_merge_or_a_mark_stands(pool: PgPool) {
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
