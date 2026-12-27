//! Migration 517 (backlog 34864fb5): a person may merge a PUBLIC author record
//! into another public one that carries the same ORCID, with the undo of any
//! author merge; and a merge of two paper records, and its undo, take a reason
//! code.
//!
//! The merge definers run as the test's superuser, like a maintenance session;
//! a publicize runs on the application role, stamped as the person. All names,
//! keys and ORCIDs are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

const ORCID: &str = "0000-0002-1825-0097";
const OTHER_ORCID: &str = "0000-0001-5109-3700";
const MIGRATION: &str = "migrations/517_public_author_merge_and_paper_codes.sql";
const UNDO: &str = "docs/runbooks/517-undo.sql";

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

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

/// An edge written as the document ingest writes it (its markers admitted).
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

/// An ingest's author record: `scope`'s own, or a public one.
async fn node(pool: &PgPool, scope: Option<Uuid>, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, scoped_name_key) \
         VALUES (sha256(gen_random_uuid()::text::bytea), $1, 'seed-derived', $2, \
                 CASE WHEN $2::uuid IS NULL THEN NULL \
                      ELSE sha256(gen_random_uuid()::text::bytea) END) RETURNING id",
    )
    .bind(name)
    .bind(scope)
    .fetch_one(pool)
    .await
    .expect("author record")
}

/// `author` is credited on a new document of `group`, with `orcid` recorded.
async fn credit(
    pool: &PgPool,
    author: Uuid,
    (by, group): (Uuid, Uuid),
    tag: &str,
    vis: &str,
    orcid: Option<&str>,
) -> Uuid {
    let p = paper(pool, &format!("10.5555/{tag}"), vis, group).await;
    let marker = orcid.map_or_else(
        || json!({"tool": "test", "by": by, "author_name": "ada_invented"}),
        |o| json!({"tool": "test", "by": by, "author_orcid": o, "author_spelling": "Ada"}),
    );
    let props = json!({ "ingest_written": marker, "position": 0 });
    edge(pool, (author, "agent"), (p, "paper"), "authored", props).await;
    p
}

/// A public author record credited on a public document of its own.
async fn public_author(pool: &PgPool, tag: &str, orcid: Option<&str>) -> Uuid {
    let who = fixture::seed_agent_with_group(pool, tag).await;
    let n = node(pool, None, "Ada Invented").await;
    credit(pool, n, who, tag, "public", orcid).await;
    n
}

async fn merge(
    pool: &PgPool,
    canonical: Uuid,
    duplicate: Uuid,
    reason: &str,
) -> Result<Uuid, String> {
    sqlx::query_scalar("SELECT public.epigraph_merge_authors($1, $2, $3)")
        .bind(canonical)
        .bind(duplicate)
        .bind(reason)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("{e:?}"))
}

async fn revert(pool: &PgPool, merge: Uuid) -> Result<Value, String> {
    sqlx::query_scalar("SELECT public.epigraph_revert_agent_merge($1, 'different_people')")
        .bind(merge)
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

/// The rows of `ids` and every column of every edge at them.
async fn rows_at(pool: &PgPool, ids: &[Uuid]) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array( \
            (SELECT jsonb_object_agg(a.id::text, to_jsonb(a) - 'updated_at') FROM agents a \
              WHERE a.id = ANY($1)), \
            (SELECT jsonb_object_agg(e.id::text, to_jsonb(e)) FROM edges e \
              WHERE (source_type = 'agent' AND source_id = ANY($1)) \
                 OR (target_type = 'agent' AND target_id = ANY($1))))",
    )
    .bind(ids)
    .fetch_one(pool)
    .await
    .expect("rows")
}

/// The edges at `id`: (edge, visibility, owner), sorted.
async fn edges_of(pool: &PgPool, id: Uuid) -> Vec<(Uuid, String, Uuid)> {
    sqlx::query_as(
        "SELECT id, visibility::text, owner_group_id FROM edges \
          WHERE $1 IN (source_id, target_id) ORDER BY id",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("edges")
}

fn csv(ids: &[Uuid]) -> String {
    let v: Vec<String> = ids.iter().map(Uuid::to_string).collect();
    v.join(",")
}

async fn stamp(conn: &mut sqlx::PgConnection, groups: &str, writable: &str, principal: &str) {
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
    .expect("stamp the session");
}

/// Where `id` resolves for an application session that reads public rows only.
async fn resolves_publicly(pool: &PgPool, id: Uuid) -> Option<Uuid> {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, "", "", "").await;
        let r: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_agent_merged_into($1)")
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .expect("merged_into");
        (conn, r)
    })
    .await
}

/// `agent` publicizes `claim` on the application role.
async fn publicize(pool: &PgPool, agent: Uuid, claim: Uuid) {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    let out = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &groups, &writable, &agent.to_string()).await;
        let out: String = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_publicize_claims(ARRAY[$1], 'as Bo Farrant asked')",
        )
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .expect("publicize");
        (conn, out)
    })
    .await;
    assert_eq!(out, "publicized");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

// ===========================================================================
// 1. Two public author records
// ===========================================================================

/// Two public records of one ORCID merge, and the undo puts every row back.
/// Merged: every edge names the survivor and keeps its readers, the merged row
/// is as it was, its id resolves for everybody and the ingest's look-up finds
/// the survivor alone. Undone: the two are kept distinct, and so is a third
/// public record of that ORCID from the survivor. Mutation: 503's AGM07; the
/// scope change made for a public node; either `IS NOT DISTINCT FROM` of the
/// undo; the pairs of 517 dropped.
#[sqlx::test(migrations = "../../migrations")]
async fn two_public_records_of_one_orcid_merge_and_the_undo_is_exact(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pm-a").await;
    let s = public_author(&pool, "pm-s", Some(ORCID)).await;
    let d = public_author(&pool, "pm-d", Some(ORCID)).await;
    let third = public_author(&pool, "pm-t", Some(ORCID)).await;
    // Private work of a group that credits the public record.
    credit(&pool, d, (a, ga), "pm-private", "group", None).await;
    let before = rows_at(&pool, &[s, d, third]).await;
    let (on_s, on_d) = (edges_of(&pool, s).await, edges_of(&pool, d).await);
    assert!(
        on_d.len() == 2 && on_d.iter().any(|e| e.1 == "group"),
        "CALIBRATION: one public and one private edge"
    );

    let m = merge(&pool, s, d, "same_orcid").await.expect("merge");
    let mut both: Vec<_> = on_s.iter().chain(&on_d).cloned().collect();
    both.sort();
    assert_eq!(edges_of(&pool, s).await, both, "moved, with their readers");
    assert_eq!(edges_of(&pool, d).await, []);
    let (now, was) = (rows_at(&pool, &[d]).await, before[0][d.to_string()].clone());
    assert_eq!(now[0][d.to_string()], was, "the merged row is as it was");
    assert_eq!(resolves_publicly(&pool, d).await, Some(s));
    let record: (String, Option<String>, bool, String) = sqlx::query_as(
        "SELECT act, orcid, num_nulls(from_group_id, to_group_id, old_scoped_name_key, \
                                      retired_scoped_name_key) = 4, reason \
           FROM agent_merges WHERE id = $1",
    )
    .bind(m)
    .fetch_one(&pool)
    .await
    .expect("record");
    assert_eq!(
        record,
        (
            "named".into(),
            Some(ORCID.into()),
            true,
            "same_orcid".into()
        )
    );
    let mut conn = pool.acquire().await.expect("conn");
    let found: BTreeSet<Uuid> = sqlx::query_scalar(
        "SELECT agent_id FROM public.epigraph_author_orcid_nodes(ARRAY[$1], NULL, ARRAY[]::uuid[])",
    )
    .bind(ORCID)
    .fetch_all(&mut *conn)
    .await
    .expect("nodes")
    .into_iter()
    .collect();
    assert_eq!(found, BTreeSet::from([s, third]));
    drop(conn);

    let out = revert(&pool, m).await.expect("revert");
    assert_eq!(out["edges_moved_back"], 2, "{out}");
    assert_eq!(out["edges_left"], json!([]), "{out}");
    assert!(out.get("identity_not_restored").is_none(), "{out}");
    assert_eq!(rows_at(&pool, &[s, d, third]).await, before);
    assert_eq!(resolves_publicly(&pool, d).await, None);
    assert!(kept_distinct(&pool, s, d).await);
    assert!(
        kept_distinct(&pool, s, third).await,
        "the third record of that ORCID is not the survivor's either"
    );
    assert!(!kept_distinct(&pool, d, third).await);
    // Both acts leave their event, under the names an auditor looks for.
    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT event_type, details ->> 'agent_id' FROM security_events \
          WHERE details ->> 'merge_id' = $1 ORDER BY event_type COLLATE \"C\"",
    )
    .bind(m.to_string())
    .fetch_all(&pool)
    .await
    .expect("events");
    let d_id = d.to_string();
    assert_eq!(
        events,
        [
            ("author.merge_reverted".into(), d_id.clone()),
            ("author.merged".into(), d_id)
        ]
    );

    // A person who names both joins them again, which ends the mark.
    merge(&pool, s, d, "mistaken_undo").await.expect("again");
    assert!(!kept_distinct(&pool, s, d).await);
}

/// The ingest finds the survivor of a merge by the ORCID, whichever record is
/// the older one. Mutation: leave an authorship on the merged record.
#[sqlx::test(migrations = "../../migrations")]
async fn the_ingests_look_up_finds_the_survivor(pool: PgPool) {
    let older = public_author(&pool, "pl-old", Some(ORCID)).await;
    let newer = public_author(&pool, "pl-new", Some(ORCID)).await;
    let anyone = fixture::public_viewer(&pool).await;
    for (canonical, duplicate) in [(older, newer), (newer, older)] {
        let m = merge(&pool, canonical, duplicate, "publication_record")
            .await
            .expect("merge");
        let mut conn = pool.acquire().await.expect("conn");
        let found = epigraph_db::repos::ingest_author::IngestAuthorRepository::by_orcid_conn(
            &mut conn, &anyone, ORCID,
        )
        .await
        .expect("look-up");
        assert_eq!(found, Some(canonical));
        drop(conn);
        revert(&pool, m).await.expect("revert");
    }
}

/// What still refuses a public duplicate, changing nothing: no ORCID on either
/// or on one, two ORCIDs, one that only a private document records, and a
/// group's record as the survivor (AGM07, whatever the reason given); a second
/// ORCID, a person and an organization (AGM08). Mutation: the check on both
/// records' public authorships replaced by one on all of them (`NULL`), on one
/// record, or on the union; the survivor's group not asked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_record_is_not_merged_without_a_public_orcid_on_both(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pr-a").await;
    let with = public_author(&pool, "pr-with", Some(ORCID)).await;
    let other = public_author(&pool, "pr-other", Some(OTHER_ORCID)).await;
    let none = public_author(&pool, "pr-none", None).await;
    let none2 = public_author(&pool, "pr-none2", None).await;
    // Credited publicly without the ORCID, which a private document records.
    let hidden = public_author(&pool, "pr-hidden", None).await;
    credit(
        &pool,
        hidden,
        (a, ga),
        "pr-hidden-doc",
        "group",
        Some(ORCID),
    )
    .await;
    let own = node(&pool, Some(ga), "Ada Invented").await;
    credit(&pool, own, (a, ga), "pr-own", "group", Some(ORCID)).await;
    // The same, on a public document: the credit is still the group's, so no ORCID
    // is public on a group's record, and AGM07 asks for its scope only to be sure.
    let shown = node(&pool, Some(ga), "Ada Invented").await;
    credit(&pool, shown, (a, ga), "pr-shown", "public", Some(ORCID)).await;
    let seen: String = sqlx::query_scalar("SELECT visibility FROM edges WHERE source_id = $1")
        .bind(shown)
        .fetch_one(&pool)
        .await
        .expect("the credit");
    assert_eq!(seen, "group");
    // The shared ORCID in public, and another one on private work.
    let two = public_author(&pool, "pr-two", Some(ORCID)).await;
    credit(
        &pool,
        two,
        (a, ga),
        "pr-two-doc",
        "group",
        Some(OTHER_ORCID),
    )
    .await;
    let org = public_author(&pool, "pr-org", Some(ORCID)).await;
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .expect("label");
    let person = fixture::seed_agent_with_group(&pool, "pr-person").await;
    credit(
        &pool,
        person.0,
        person,
        "pr-person-doc",
        "public",
        Some(ORCID),
    )
    .await;

    let ids = [
        with, other, none, none2, hidden, own, shown, two, org, person.0,
    ];
    let before = rows_at(&pool, &ids).await;
    for (canonical, duplicate, code) in [
        (none, none2, "AGM07"),
        (with, none, "AGM07"),
        (none, with, "AGM07"),
        (with, other, "AGM07"),
        (with, hidden, "AGM07"),
        (hidden, with, "AGM07"),
        (own, with, "AGM07"),
        (shown, with, "AGM07"),
        (with, two, "AGM08"),
        (with, org, "AGM08"),
        (with, person.0, "AGM08"),
        (person.0, with, "AGM08"),
    ] {
        for reason in ["author_confirmed", "same_orcid"] {
            let e = merge(&pool, canonical, duplicate, reason)
                .await
                .expect_err(code);
            assert!(e.contains(code), "{canonical} {duplicate} {code}: {e}");
            assert!(!e.contains(ORCID) && !e.contains(OTHER_ORCID), "{e}");
        }
    }
    assert_eq!(rows_at(&pool, &ids).await, before);
    let merges: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_merges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(merges, 0);
}

/// A group's record was merged into a public one, which is then merged into
/// another public one: both old ids resolve to the last, and the undos run from
/// the end and are exact. Mutation: the undo's lock name without its COALESCE
/// (a NULL key takes no lock and is no error, so this pins the order only); the
/// scope restored for a public record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_through_a_public_record_is_undone_from_its_end(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pc-a").await;
    let s = public_author(&pool, "pc-s", Some(ORCID)).await;
    let d = public_author(&pool, "pc-d", Some(ORCID)).await;
    let own = node(&pool, Some(ga), "A. Invented").await;
    credit(&pool, own, (a, ga), "pc-own", "group", Some(ORCID)).await;
    let ids = [s, d, own];
    let before = rows_at(&pool, &ids).await;
    let first = merge(&pool, d, own, "same_orcid").await.expect("group's");
    let between = rows_at(&pool, &ids).await;
    let second = merge(&pool, s, d, "same_orcid").await.expect("public");
    for id in [own, d] {
        let to: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_agent_merged_into($1)")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("resolve");
        assert_eq!(to, Some(s));
    }
    let e = revert(&pool, first).await.expect_err("not from the middle");
    assert!(e.contains("AGM04"), "{e}");
    revert(&pool, second).await.expect("the later one");
    assert_eq!(rows_at(&pool, &ids).await, between);
    revert(&pool, first).await.expect("then the first");
    assert_eq!(rows_at(&pool, &ids).await, before);
}

/// A merge's record names a group and both keys, or none of them and then only
/// for a person's merge into a public record by ORCID. Mutation: the CHECK
/// dropped, or either half of it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_record_is_a_groups_or_a_public_one(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pk-a").await;
    let s = public_author(&pool, "pk-s", Some(ORCID)).await;
    let d = public_author(&pool, "pk-d", Some(ORCID)).await;
    let own = node(&pool, Some(ga), "A. Invented").await;
    credit(&pool, own, (a, ga), "pk-own", "group", Some(ORCID)).await;
    let public = merge(&pool, s, d, "same_orcid").await.expect("public");
    let group = merge(&pool, s, own, "same_orcid").await.expect("group's");
    for (id, set) in [
        (group, "from_group_id = NULL"),
        (group, "old_scoped_name_key = NULL"),
        (public, "retired_scoped_name_key = sha256('x')"),
        (public, "act = 'publicize'"),
        (public, "orcid = NULL"),
        (public, "to_group_id = merged_into"),
    ] {
        let e = sqlx::query(&format!("UPDATE agent_merges SET {set} WHERE id = $1"))
            .bind(id)
            .execute(&pool)
            .await
            .expect_err(set);
        assert!(
            e.to_string().contains("agent_merges_public_check"),
            "{set}: {e}"
        );
    }
}

/// Waits until a session of this database waits for an advisory lock, a row or
/// a table, or until `done`.
async fn blocked(pool: &PgPool, done: impl Fn() -> bool) -> bool {
    for _ in 0..600 {
        if done() {
            return false;
        }
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waits {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("neither blocked nor done");
}

/// A public ingest that has chosen the record a person merges away: the merge
/// waits for it and moves its credit too, so the next look-up finds the
/// survivor. By ORCID and by name. An ingest does not wait for another one.
/// (The ingest itself, against a merge under way: `ingest_author_orcid` of
/// `epigraph-mcp`.) Mutation: the merge's locks dropped, or either kind.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_waits_for_an_ingest_that_chose_the_merged_record(pool: PgPool) {
    use epigraph_db::repos::ingest_author::IngestAuthorRepository;
    let who = fixture::seed_agent_with_group(&pool, "pw-who").await;
    let anyone = fixture::public_viewer(&pool).await;
    for (i, by_name) in [false, true].into_iter().enumerate() {
        let d = public_author(&pool, &format!("pw-d{i}"), Some(ORCID)).await;
        let s = public_author(&pool, &format!("pw-s{i}"), Some(ORCID)).await;
        let (identity, marker) = if by_name {
            credit(&pool, d, who, "pw-named", "public", None).await;
            (
                "public:name:ada_invented".to_string(),
                json!({"tool": "test", "by": who.0, "author_name": "ada_invented"}),
            )
        } else {
            (
                format!("public:orcid:{ORCID}"),
                json!({"tool": "test", "by": who.0, "author_orcid": ORCID}),
            )
        };
        let doc = paper(&pool, &format!("10.5555/pw-late-{i}"), "public", who.1).await;

        let mut ingest = pool.begin().await.expect("tx");
        let mut other = pool.begin().await.expect("tx");
        for conn in [&mut other, &mut ingest] {
            IngestAuthorRepository::hold_identities_conn(conn, std::slice::from_ref(&identity))
                .await
                .expect("two ingests hold it together");
        }
        other.rollback().await.expect("the other one ends");
        if !by_name {
            let found = IngestAuthorRepository::by_orcid_conn(&mut ingest, &anyone, ORCID)
                .await
                .expect("look-up");
            assert_eq!(found, Some(d), "CALIBRATION: the older one is chosen");
        }
        let p2 = pool.clone();
        let person = tokio::spawn(async move { merge(&p2, s, d, "same_orcid").await });
        let waited = blocked(&pool, || person.is_finished()).await;
        sqlx::query(
            "SELECT set_config('epigraph.ingest_written_edge', 'on', true), \
                    set_config('epigraph.ingest_authorship_edge', 'on', true)",
        )
        .execute(&mut *ingest)
        .await
        .expect("declare the ingest");
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) VALUES ($1, 'agent', $2, 'paper', 'authored', $3)",
        )
        .bind(d)
        .bind(doc)
        .bind(json!({ "ingest_written": marker }))
        .execute(&mut *ingest)
        .await
        .expect("the credit");
        ingest.commit().await.expect("commit");
        person.await.expect("join").expect("merge");
        assert_eq!(edges_of(&pool, d).await, [], "nothing on the merged record");
        assert!(waited, "the merge waited for the ingest");
        let mut conn = pool.acquire().await.expect("conn");
        let found = IngestAuthorRepository::by_orcid_conn(&mut conn, &anyone, ORCID)
            .await
            .expect("look-up");
        assert_eq!(found, Some(s));
        drop(conn);
        // Out of the next round's way.
        sqlx::query("DELETE FROM edges WHERE source_id = $1 AND relationship = 'authored'")
            .bind(s)
            .execute(&pool)
            .await
            .expect("clean");
    }
}

/// A value that is no ORCID joins nobody, though both public records hold it:
/// the form and the check digit are asked. Mutation: either check dropped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_value_that_is_no_orcid_joins_no_public_records(pool: PgPool) {
    for (i, (value, joins)) in [
        ("", false),
        (" ", false),
        ("garbage", false),
        ("0000-0000-0000-0000", false),
        ("0000-0002-1825-0098", false),
        ("000000021825-0097", false),
        ("https://orcid.org/0000-0002-1825-0097", false),
        ("0000-0002-1694-233x", false),
        ("0000-0002-1694-233X", true),
        (OTHER_ORCID, true),
    ]
    .into_iter()
    .enumerate()
    {
        let s = public_author(&pool, &format!("pf-s{i}"), Some(value)).await;
        let d = public_author(&pool, &format!("pf-d{i}"), Some(value)).await;
        match merge(&pool, s, d, "same_orcid").await {
            Ok(_) => assert!(joins, "{value:?} joined two records"),
            Err(e) => assert!(!joins && e.contains("AGM07"), "{value:?}: {e}"),
        }
    }
}

/// The undo names the public records still merged into the survivor that are the
/// same author. Mutation: the groups of the two merges compared with `=`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_names_the_later_public_merge(pool: PgPool) {
    let s = public_author(&pool, "pn-s", Some(ORCID)).await;
    let mut of = Vec::new();
    for tag in ["pn-1", "pn-2"] {
        let d = public_author(&pool, tag, Some(ORCID)).await;
        of.push((d, merge(&pool, s, d, "same_orcid").await.expect("merge")));
    }
    let out = revert(&pool, of[0].1).await.expect("undo");
    assert_eq!(out["newer_still_merged"], json!([of[1].0]), "{out}");
}

/// The undo of a GROUP's merge keeps the group's records apart from the
/// survivor, and says nothing about public records of that ORCID. Mutation: the
/// public records looked up for every undo.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_of_a_groups_merge_marks_no_public_record(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pg-a").await;
    let s = public_author(&pool, "pg-s", Some(ORCID)).await;
    let other = public_author(&pool, "pg-o", Some(ORCID)).await;
    let own = node(&pool, Some(ga), "A. Invented").await;
    credit(&pool, own, (a, ga), "pg-own", "group", Some(ORCID)).await;
    let m = merge(&pool, s, own, "same_orcid").await.expect("merge");
    revert(&pool, m).await.expect("undo");
    assert!(kept_distinct(&pool, s, own).await);
    assert!(!kept_distinct(&pool, s, other).await);
}

/// A credit the merge closed, on a document that is gone since, does not stop
/// the undo and is not touched. Mutation: the ends not asked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_closed_credit_on_a_document_that_is_gone_stays_closed(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pe-a").await;
    let doc = paper(&pool, "10.5555/pe-1", "group", ga).await;
    let s = node(&pool, Some(ga), "pe s").await;
    let d = node(&pool, Some(ga), "pe d").await;
    credited(&pool, s, doc, a).await;
    let of_d = credited(&pool, d, doc, a).await;
    let m = merge(&pool, s, d, "author_confirmed").await.expect("merge");
    assert!(
        credits(&pool, d, doc).await.is_empty(),
        "CALIBRATION: closed"
    );
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    sqlx::query("DELETE FROM papers WHERE id = $1")
        .bind(doc)
        .execute(&mut *tx)
        .await
        .expect("gone");
    tx.commit().await.expect("commit");
    let out = revert(&pool, m).await.expect("the undo still runs");
    assert_eq!(out["edges_reopened"], 0, "{out}");
    let closed: bool = sqlx::query_scalar("SELECT valid_to IS NOT NULL FROM edges WHERE id = $1")
        .bind(of_d)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert!(closed);
}

// ===========================================================================
// 2. Paper records
// ===========================================================================

async fn paper_reasons(pool: &PgPool, verb: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT unnest(public.epigraph_paper_merge_reasons($1))")
        .bind(verb)
        .fetch_all(pool)
        .await
        .expect("codes")
}

/// A's private copy of a document that has a public row, and its claim.
async fn private_copy(pool: &PgPool, a: Uuid, ga: Uuid, tag: &str) -> (Uuid, Uuid) {
    let (_, go) = fixture::seed_agent_with_group(pool, &format!("{tag}-o")).await;
    let doi = format!("10.5555/{tag}");
    paper(pool, &doi, "public", go).await;
    let copy = paper(pool, &doi, "group", ga).await;
    let claim = fixture::seed_group_claim(pool, a, ga, &format!("finding {tag}")).await;
    let props = json!({"ingest_written": {"tool": "test", "by": a}});
    edge(pool, (copy, "paper"), (claim, "claim"), "asserts", props).await;
    (copy, claim)
}

async fn paper_merge(pool: &PgPool, copy: Uuid) -> (Uuid, String) {
    sqlx::query_as(
        "SELECT id, reason FROM paper_merges WHERE merged_paper_id = $1 AND reverted_at IS NULL",
    )
    .bind(copy)
    .fetch_one(pool)
    .await
    .expect("a live paper merge")
}

async fn revert_paper(pool: &PgPool, merge: Uuid, reason: Option<&str>) -> Result<Value, String> {
    sqlx::query_scalar("SELECT public.epigraph_revert_paper_merge($1, $2)")
        .bind(merge)
        .bind(reason)
        .fetch_one(pool)
        .await
        .map_err(|e| {
            let db = e.as_database_error().expect("a database refusal");
            assert_eq!(db.code().as_deref(), Some("22023"), "{db}");
            db.message().to_string()
        })
}

/// The merge a publicize makes of two paper records is recorded by code, in the
/// merge record and in the key correction; the act's own reason stays in the
/// act's event. The undo takes each code of its list and nothing else, naming
/// the codes and repeating nothing. A merge recorded before 517 keeps its text
/// and is undone with a code. Mutation: 476's `p_reason` in either place; 406's
/// check of the undo's reason, or the list of `merge` in its place.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_merge_and_its_undo_hold_a_code(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pp-a").await;
    let (merges, undos) = (
        paper_reasons(&pool, "merge").await,
        paper_reasons(&pool, "undo").await,
    );
    assert!(!merges.is_empty() && undos.len() > 1);
    assert!(merges.iter().all(|c| !undos.contains(c)));
    assert!(paper_reasons(&pool, "act").await.is_empty());
    for (i, undo) in undos.iter().enumerate() {
        let (copy, claim) = private_copy(&pool, a, ga, &format!("pp-{i}")).await;
        publicize(&pool, a, claim).await;
        let (m, reason) = paper_merge(&pool, copy).await;
        assert_eq!(reason, "same_document_key");
        assert!(merges.contains(&reason));
        let audit: Vec<String> =
            sqlx::query_scalar("SELECT reason FROM paper_correction_audit WHERE paper_id = $1")
                .bind(copy)
                .fetch_all(&pool)
                .await
                .expect("audit");
        assert!(
            audit.len() == 1 && audit[0].ends_with(": same_document_key"),
            "{audit:?}"
        );
        if i == 0 {
            let event: Value = sqlx::query_scalar(
                "SELECT details FROM security_events WHERE event_type = 'paper.widened'",
            )
            .fetch_one(&pool)
            .await
            .expect("event");
            assert_eq!(event["reason"], "as Bo Farrant asked", "{event}");
            let padded = format!(" {undo}");
            for given in [
                None,
                Some(""),
                Some("as Bo Farrant told us"),
                Some(merges[0].as_str()),
                Some(&padded),
            ] {
                let e = revert_paper(&pool, m, given).await.expect_err("no code");
                assert!(
                    e.starts_with("PTM02: ") && e.contains(&undos.join(", ")),
                    "{e}"
                );
                assert!(!e.contains("Farrant") && !e.contains(&merges[0]), "{e}");
            }
            // As 406 and 476 recorded it.
            sqlx::query("UPDATE paper_merges SET reason = 'as they told us' WHERE id = $1")
                .bind(m)
                .execute(&pool)
                .await
                .expect("an older record holds a text");
        }
        revert_paper(&pool, m, Some(undo)).await.expect("a code");
        let held: (String, String) =
            sqlx::query_as("SELECT reason, revert_reason FROM paper_merges WHERE id = $1")
                .bind(m)
                .fetch_one(&pool)
                .await
                .expect("record");
        let first = if i == 0 {
            "as they told us"
        } else {
            "same_document_key"
        };
        assert_eq!(held, (first.to_string(), undo.clone()));
    }
}

/// The document of `private_copy`: (the public row, A's copy, A's claim).
async fn two_copies(pool: &PgPool, a: Uuid, ga: Uuid, tag: &str) -> (Uuid, Uuid, Uuid) {
    let (copy, claim) = private_copy(pool, a, ga, tag).await;
    let public = sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1 AND id <> $2")
        .bind(format!("10.5555/{tag}"))
        .bind(copy)
        .fetch_one(pool)
        .await
        .expect("the public row");
    (public, copy, claim)
}

/// `by`'s ingest credits `author` on `doc`.
async fn credited(pool: &PgPool, author: Uuid, doc: Uuid, by: Uuid) -> Uuid {
    let props = json!({"ingest_written": {"tool": "test", "by": by}, "position": 0});
    edge(pool, (author, "agent"), (doc, "paper"), "authored", props).await
}

/// The credits of `author` on `doc` that are in force.
async fn credits(pool: &PgPool, author: Uuid, doc: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'authored' AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(author)
    .bind(doc)
    .fetch_all(pool)
    .await
    .expect("credits")
}

async fn author_merge(pool: &PgPool, merged: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM agent_merges WHERE merged_agent_id = $1 AND reverted_at IS NULL",
    )
    .bind(merged)
    .fetch_one(pool)
    .await
    .expect("a live author merge")
}

/// Two records, one credited on the public row of a document and one on A's
/// copy, merge into a third; then the two rows merge, which closes the second
/// credit as a repeat of the first. In whatever order the three merges are
/// undone, each record that stands has its own credit, once, on the row that
/// holds the document then. Mutation: either `517:` step of the undo dropped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_credit_a_paper_merge_closed_is_given_back_by_an_author_undo(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pc-a").await;
    for (i, order) in ["bdp", "bpd", "dbp", "dpb", "pbd", "pdb"]
        .iter()
        .enumerate()
    {
        let tag = format!("pc-{i}");
        let (public, copy, claim) = two_copies(&pool, a, ga, &tag).await;
        let s = node(&pool, Some(ga), &format!("{tag} s")).await;
        let b = node(&pool, Some(ga), &format!("{tag} b")).await;
        let d = node(&pool, Some(ga), &format!("{tag} d")).await;
        let of_b = credited(&pool, b, public, a).await;
        let of_d = credited(&pool, d, copy, a).await;
        for n in [b, d] {
            merge(&pool, s, n, "author_confirmed").await.expect("merge");
        }
        publicize(&pool, a, claim).await;
        let (papers, _) = paper_merge(&pool, copy).await;
        assert_eq!(credits(&pool, s, public).await, [of_b], "CALIBRATION");

        let (mut b_in, mut d_in, mut one) = (true, true, true);
        for step in order.chars() {
            match step {
                'b' => {
                    let out = revert(&pool, author_merge(&pool, b).await)
                        .await
                        .expect("undo");
                    b_in = false;
                    let given = &out["reopened_for_survivor"][0];
                    if d_in && one {
                        let want = json!({"edge_id": of_d, "paper_merge_id": papers,
                                          "in_place_of": of_b});
                        assert_eq!(given, &want, "{order}: {out}");
                    } else {
                        assert_eq!(given, &Value::Null, "{order}: {out}");
                    }
                }
                'd' => {
                    let out = revert(&pool, author_merge(&pool, d).await)
                        .await
                        .expect("undo");
                    d_in = false;
                    assert_eq!(
                        out["edges_reopened"],
                        i32::from(b_in && one),
                        "{order}: {out}"
                    );
                }
                _ => {
                    revert_paper(&pool, papers, Some("rollback"))
                        .await
                        .expect("undo");
                    one = false;
                }
            }
            let of_copy = if one { public } else { copy };
            let at = format!("{order} after {step}");
            let mut held = credits(&pool, s, public).await;
            if !one {
                held.extend(credits(&pool, s, copy).await);
            }
            let want: Vec<Uuid> = match (b_in, d_in, one) {
                (true, true, false) => vec![of_b, of_d],
                (true, _, _) => vec![of_b],
                (false, true, _) => vec![of_d],
                (false, false, _) => vec![],
            };
            assert_eq!(held, want, "{at}: the survivor");
            if !b_in {
                assert_eq!(credits(&pool, b, public).await, [of_b], "{at}: b");
            }
            if !d_in {
                assert_eq!(credits(&pool, d, of_copy).await, [of_d], "{at}: d");
            }
        }
    }
}

/// A credit that was retracted does not come back. In the first case the paper
/// rows merged before the author merge, so the closed credit repeated the
/// survivor's own, retracted since; in the second it repeated the merged
/// record's own. Mutation: the paper merge need not be the later one; the other
/// rows of the record not asked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_credit_a_paper_merge_repeated_stays_retracted(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pr-a").await;
    let retract = |id: Uuid| {
        sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
            .bind(id)
            .execute(&pool)
    };

    let (public, copy, claim) = two_copies(&pool, a, ga, "pr-1").await;
    let s = node(&pool, Some(ga), "pr-1 s").await;
    let own = credited(&pool, s, public, a).await;
    credited(&pool, s, copy, a).await;
    publicize(&pool, a, claim).await;
    assert_eq!(credits(&pool, s, public).await, [own], "CALIBRATION");
    retract(own).await.expect("retract");
    let b = node(&pool, Some(ga), "pr-1 b").await;
    let of_b = credited(&pool, b, public, a).await;
    let m = merge(&pool, s, b, "author_confirmed").await.expect("merge");
    assert_eq!(credits(&pool, s, public).await, [of_b], "CALIBRATION");
    let out = revert(&pool, m).await.expect("undo");
    assert_eq!(out["reopened_for_survivor"], json!([]), "{out}");
    assert!(credits(&pool, s, public).await.is_empty(), "{out}");

    let (public, copy, claim) = two_copies(&pool, a, ga, "pr-2").await;
    let s = node(&pool, Some(ga), "pr-2 s").await;
    let d = node(&pool, Some(ga), "pr-2 d").await;
    let first = credited(&pool, d, public, a).await;
    credited(&pool, d, copy, a).await;
    let m = merge(&pool, s, d, "author_confirmed").await.expect("merge");
    publicize(&pool, a, claim).await;
    assert_eq!(credits(&pool, s, public).await, [first], "CALIBRATION");
    retract(first).await.expect("retract");
    let out = revert(&pool, m).await.expect("undo");
    assert_eq!(out["edges_reopened"], 0, "{out}");
    assert!(credits(&pool, d, public).await.is_empty(), "{out}");
}

/// An ingest that had read B before it was merged credits it afterwards, when D,
/// merged later, had brought the survivor the same credit. The late one is
/// closed as its repeat, in the record of the older merge. Undoing D's merge
/// gives it to the survivor, and undoing B's gives it to B. What B's merge itself
/// closed is not such a credit: it repeated one that was retracted. Mutation:
/// only a merge made later counts; the older merge's own closures count too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_late_credit_an_older_merge_closed_is_given_back(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "lw-a").await;
    let doc = paper(&pool, "10.5555/lw-1", "group", ga).await;
    let s = node(&pool, Some(ga), "lw s").await;
    let b = node(&pool, Some(ga), "lw b").await;
    let d = node(&pool, Some(ga), "lw d").await;
    let of_d = credited(&pool, d, doc, a).await;
    let mut merges = Vec::new();
    for n in [b, d] {
        merges.push(merge(&pool, s, n, "author_confirmed").await.expect("merge"));
    }
    let late = credited(&pool, b, doc, a).await;
    sqlx::query("SELECT public.epigraph_author_follow_merge($1, 'named', NULL)")
        .bind(b)
        .execute(&pool)
        .await
        .expect("the next act takes it on");
    assert_eq!(credits(&pool, s, doc).await, [of_d], "CALIBRATION");
    let out = revert(&pool, merges[1]).await.expect("undo");
    assert_eq!(
        out["reopened_for_survivor"],
        json!([{"edge_id": late, "merge_id": merges[0], "agent_id": b, "in_place_of": of_d}])
    );
    assert_eq!(credits(&pool, s, doc).await, [late]);
    assert_eq!(credits(&pool, d, doc).await, [of_d]);
    revert(&pool, merges[0]).await.expect("undo");
    assert!(credits(&pool, s, doc).await.is_empty());
    assert_eq!(credits(&pool, b, doc).await, [late]);

    let doc = paper(&pool, "10.5555/lw-2", "group", ga).await;
    let s = node(&pool, Some(ga), "lw s2").await;
    let b = node(&pool, Some(ga), "lw b2").await;
    let d = node(&pool, Some(ga), "lw d2").await;
    let own = credited(&pool, s, doc, a).await;
    credited(&pool, b, doc, a).await;
    credited(&pool, d, doc, a).await;
    merge(&pool, s, b, "author_confirmed").await.expect("merge");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(own)
        .execute(&pool)
        .await
        .expect("retract");
    let m = merge(&pool, s, d, "author_confirmed").await.expect("merge");
    let out = revert(&pool, m).await.expect("undo");
    assert_eq!(out["reopened_for_survivor"], json!([]), "{out}");
    assert!(credits(&pool, s, doc).await.is_empty(), "{out}");
}

/// What of a record's credits a paper merge closed as a repeat of the survivor's,
/// and the undo gives back. `plain`: that one. `other ingester`: also when the
/// record has another in force there that another ingester wrote. Not when it
/// was `moved` to a third record since, which the undo leaves, nor when it would
/// have `ended` by now without the paper merge. Mutation: `ingested_by` not
/// compared; an edge that was left considered; the earlier end date not asked.
#[sqlx::test(migrations = "../../migrations")]
async fn which_closed_credit_of_the_record_the_undo_reopens(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pq-a").await;
    for case in ["plain", "other ingester", "moved", "ended"] {
        let tag = format!("pq-{}", case.replace(' ', "-"));
        let (public, copy, claim) = two_copies(&pool, a, ga, &tag).await;
        let s = node(&pool, Some(ga), &format!("{tag} s")).await;
        let d = node(&pool, Some(ga), &format!("{tag} d")).await;
        let third = node(&pool, Some(ga), &format!("{tag} t")).await;
        let of_s = credited(&pool, s, public, a).await;
        let of_d = credited(&pool, d, copy, a).await;
        let mut kept = vec![of_s];
        if case == "other ingester" {
            let props = json!({"ingest_written": {"tool": "test", "by": a}, "position": 0,
                               "ingested_by": third});
            kept.push(edge(&pool, (d, "agent"), (public, "paper"), "authored", props).await);
        }
        let m = merge(&pool, s, d, "author_confirmed").await.expect("merge");
        publicize(&pool, a, claim).await;
        let (papers, _) = paper_merge(&pool, copy).await;
        let mut held = credits(&pool, s, public).await;
        held.sort();
        kept.sort();
        assert_eq!(
            held, kept,
            "{case}: CALIBRATION, the copy's credit is closed"
        );
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
            .execute(&mut *tx)
            .await
            .expect("declare");
        match case {
            "moved" => {
                sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
                    .bind(of_d)
                    .bind(third)
                    .execute(&mut *tx)
                    .await
                    .expect("moved by hand");
            }
            "ended" => {
                sqlx::query(
                    "UPDATE paper_merges SET closed_edges = jsonb_set(closed_edges, \
                            ARRAY[$2::text, 'prior_valid_to'], \
                            to_jsonb(now() - interval '1 hour')) WHERE id = $1",
                )
                .bind(papers)
                .bind(of_d)
                .execute(&mut *tx)
                .await
                .expect("an end date of its own");
            }
            _ => {}
        }
        tx.commit().await.expect("commit");
        let out = revert(&pool, m).await.expect("undo");
        let gives = matches!(case, "plain" | "other ingester");
        assert_eq!(out["edges_reopened"], i32::from(gives), "{case}: {out}");
        let left = if case == "moved" {
            json!([of_d])
        } else {
            json!([])
        };
        assert_eq!(out["edges_left"], left, "{case}: {out}");
        assert_eq!(
            credits(&pool, d, public).await.contains(&of_d),
            gives,
            "{case}"
        );
        assert!(credits(&pool, third, public).await.is_empty(), "{case}");
    }
}

/// The undo of a paper merge takes the epoch rows before anything a narrowing
/// may hold: while it waits for one, `edges` and its own rows are free. It runs
/// on once the row is. Mutation: the step dropped, or taken after a row of the
/// merge.
#[sqlx::test(migrations = "../../migrations")]
async fn the_paper_undo_takes_the_epoch_rows_first(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pl-a").await;
    let (_, copy, claim) = two_copies(&pool, a, ga, "pl-1").await;
    publicize(&pool, a, claim).await;
    let (m, _) = paper_merge(&pool, copy).await;
    let mut narrowing = pool.begin().await.expect("tx");
    let rows = sqlx::query(
        "SELECT 1 FROM readable_set_epochs \
          WHERE owner_group_id = '00000000-0000-0000-0000-000000000000' FOR NO KEY UPDATE",
    )
    .execute(&mut *narrowing)
    .await
    .expect("the epoch row")
    .rows_affected();
    assert_eq!(rows, 1, "CALIBRATION");
    let p2 = pool.clone();
    let undo = tokio::spawn(async move { revert_paper(&p2, m, Some("rollback")).await });
    assert!(blocked(&pool, || undo.is_finished()).await, "it waits");
    for sql in [
        "LOCK TABLE edges IN SHARE ROW EXCLUSIVE MODE NOWAIT",
        "SELECT 1 FROM paper_merges FOR UPDATE NOWAIT",
        "SELECT 1 FROM papers FOR UPDATE NOWAIT",
    ] {
        sqlx::query(sql)
            .execute(&mut *narrowing)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    narrowing.commit().await.expect("commit");
    undo.await.expect("join").expect("undone");
}

/// The record had itself taken in another one credited on the same copy, whose
/// credit that merge closed. That is no retraction: the undo still gives the
/// record its credit. Mutation: only what paper merges closed is passed over.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeat_the_record_had_taken_in_is_no_retraction(pool: PgPool) {
    let (a, ga) = fixture::seed_human_operator(&pool, "pi-a").await;
    let (public, copy, claim) = two_copies(&pool, a, ga, "pi-1").await;
    let mut of = Vec::new();
    for (name, doc) in [
        ("s", None),
        ("b", Some(public)),
        ("d", Some(copy)),
        ("e", Some(copy)),
    ] {
        let n = node(&pool, Some(ga), &format!("pi-1 {name}")).await;
        let credit = match doc {
            Some(doc) => Some(credited(&pool, n, doc, a).await),
            None => None,
        };
        of.push((n, credit));
    }
    let (s, b, d, e) = (of[0].0, of[1], of[2], of[3]);
    merge(&pool, d.0, e.0, "author_confirmed")
        .await
        .expect("merge");
    for n in [b.0, d.0] {
        merge(&pool, s, n, "author_confirmed").await.expect("merge");
    }
    publicize(&pool, a, claim).await;
    assert_eq!(
        credits(&pool, s, public).await,
        [b.1.expect("b")],
        "CALIBRATION"
    );
    revert(&pool, author_merge(&pool, d.0).await)
        .await
        .expect("undo");
    assert_eq!(credits(&pool, d.0, public).await, [d.1.expect("d")]);
    assert_eq!(credits(&pool, s, public).await, [b.1.expect("b")]);
}

// ===========================================================================
// 3. The migration and its undo
// ===========================================================================

async fn migrate(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// Every function of `public` whole, with owner and grants, and every column
/// and constraint of the two merge tables.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) || ' ' \
                || p.prosecdef::text || p.provolatile::text || ' ' \
                || COALESCE(p.proconfig::text, '-') || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || a.attrelid::regclass::text || '.' || a.attname || ' ' \
                || a.attnotnull::text \
           FROM pg_attribute a WHERE a.attnum > 0 AND a.attrelid IN \
                ('public.agent_merges'::regclass, 'public.paper_merges'::regclass) \
         UNION ALL \
         SELECT 'con ' || k.conrelid::regclass::text || '.' || k.conname || ' ' \
                || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k WHERE k.conrelid IN \
                ('public.agent_merges'::regclass, 'public.paper_merges'::regclass)",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

/// `sql` refuses with 55000 and `why`, and leaves the catalog as it was.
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

/// The undo returns the functions, columns and constraints to what they were
/// below 517, a second run changes nothing, 517 applies again, and 503's undo
/// refuses until 517's has run. Mutation: a character of a restored body
/// edited; the DROP of the function or of the CHECK, or a SET NOT NULL removed.
#[sqlx::test(migrations = false)]
async fn the_undo_returns_the_catalog_below_517(pool: PgPool) {
    migrate(&pool, 516).await;
    let before = catalog(&pool).await;
    let apply = format!("BEGIN; {} COMMIT;", repo_file(MIGRATION));
    let undo = repo_file(UNDO);
    let undo_503 = repo_file("docs/runbooks/503-undo.sql");
    for _ in 0..2 {
        sqlx::raw_sql(&apply).execute(&pool).await.expect("517");
        assert_eq!(
            catalog(&pool).await.difference(&before).count(),
            10,
            "five functions re-stated and one new, three columns, one constraint"
        );
        refuses(&pool, &undo_503, "Nothing was changed").await;
        refuses(&pool, &apply, "Nothing was changed").await;
        for run in ["first", "second"] {
            sqlx::raw_sql(&undo)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("the {run} run of the undo: {e}"));
            assert_eq!(catalog(&pool).await, before, "after the {run} run");
        }
    }
    sqlx::raw_sql(&undo_503)
        .execute(&pool)
        .await
        .expect("then 503's undo applies");
}

/// The undo refuses while a public record is merged away. Once that merge is
/// undone it runs, keeps the record, and leaves the three columns nullable
/// under it; the next run of the migration takes it. Mutation: the check
/// removed from the undo, or its SET NOT NULL made without a look at the rows.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_waits_for_a_public_merge(pool: PgPool) {
    let s = public_author(&pool, "pu-s", Some(ORCID)).await;
    let d = public_author(&pool, "pu-d", Some(ORCID)).await;
    let m = merge(&pool, s, d, "same_orcid").await.expect("merge");
    let undo = repo_file(UNDO);
    refuses(&pool, &undo, "a merge of a public author record stands").await;
    revert(&pool, m).await.expect("revert");
    let rows = rows_at(&pool, &[s, d]).await;
    sqlx::raw_sql(&undo).execute(&pool).await.expect("the undo");
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_merges WHERE from_group_id IS NULL")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(kept, 1);
    assert_eq!(rows_at(&pool, &[s, d]).await, rows);
    let e = merge(&pool, s, d, "same_orcid").await.expect_err("503's");
    assert!(e.contains("AGM07"), "{e}");
    sqlx::raw_sql(&format!("BEGIN; {} COMMIT;", repo_file(MIGRATION)))
        .execute(&pool)
        .await
        .expect("517 again");
    merge(&pool, s, d, "same_orcid").await.expect("merge again");
}

/// 517 and its undo change nothing over a body they do not know. Mutation: the
/// check removed from either.
#[sqlx::test(migrations = false)]
async fn migration_517_and_its_undo_refuse_a_later_body(pool: PgPool) {
    migrate(&pool, 516).await;
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_revert_paper_merge( \
             p_merge uuid, p_reason text) RETURNS jsonb \
         LANGUAGE sql AS 'SELECT ''{}''::jsonb'",
    )
    .execute(&pool)
    .await
    .expect("another body");
    let what = "epigraph_revert_paper_merge(uuid, text)";
    refuses(&pool, &format!("BEGIN; {}", repo_file(MIGRATION)), what).await;
    refuses(&pool, &repo_file(UNDO), what).await;
}
