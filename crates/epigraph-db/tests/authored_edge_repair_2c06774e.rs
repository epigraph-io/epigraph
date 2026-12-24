//! The operator repair of moved AUTHORED edges (backlog `2c06774e`,
//! `docs/runbooks/authored-edge-repair-2c06774e.sql` and its undo), run
//! against a throwaway database.
//!
//! The fixture plants the shapes the pre-K1 cascades left behind: an agent's
//! AUTHORED edge re-pointed (an in-place `UPDATE target_id`, as the old
//! supersede, dedup and consolidate edge migrations did) from the claim the
//! agent wrote onto a newer successor, dedup canonical or merged claim. Around
//! them it plants every row the census must NOT take: same-transaction clock
//! noise (a target a fraction of a second newer than its edge), corroboration
//! and `was_created = false` re-assertions, a supersession act edge and a
//! retired edge. The tests pin that
//!
//! * the dry run lists exactly the moved edges with the cause and original
//!   claim the graph gives, writes nothing (no backup schema, no edge
//!   change), and leaves `unknown`, `ambiguous`, `own_claim` (the edge sits
//!   on a claim its source wrote), `author_mismatch` (the sole candidate
//!   original is another agent's) and the report-only older-survivor rows
//!   unrepaired;
//! * an apply needs the dry run's census fingerprint, runs in batches, drives
//!   the census of repairable moved edges to 0, retires each moved edge by
//!   `valid_to` alone and puts an unsigned replacement on the original
//!   claim, and a signed moved edge verifies exactly as before;
//! * the undo restores the edge table row for row.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::edge_signature::{
    EdgeSignOutcome, EdgeSignatureCheck, EdgeSignatureRepository,
};
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use uuid::Uuid;

const REPAIR: &str = "authored-edge-repair-2c06774e.sql";
const UNDO: &str = "authored-edge-repair-2c06774e-undo.sql";
const BACKUP: &str = "ops_backup.authored_edge_repair_2c06774e";

fn runbook(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/runbooks")
            .join(name),
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// A claim by `agent` created `at` (an SQL expression over `now()`), with an
/// optional `supersedes`, currency and properties: the shapes the cascades
/// left, written directly on the harness (superuser) connection.
async fn claim(
    pool: &PgPool,
    agent: Uuid,
    at: &str,
    supersedes: Option<Uuid>,
    current: bool,
    properties: serde_json::Value,
) -> Uuid {
    claim_owned(pool, agent, at, supersedes, current, properties, None).await
}

/// [`claim`] with its tenancy: public and world-owned for `None`, otherwise
/// `visibility = 'group'` owned by the given group.
async fn claim_owned(
    pool: &PgPool,
    agent: Uuid,
    at: &str,
    supersedes: Option<Uuid>,
    current: bool,
    properties: serde_json::Value,
    group: Option<Uuid>,
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    let (visibility, owner) = match group {
        Some(g) => ("group", g),
        None => ("public", fixture::world_group(pool).await),
    };
    sqlx::query(&format!(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, supersedes, properties, created_at, \
                             updated_at) \
         VALUES ($1, $2, $3, 0.6, $4, $5, $9, $6, $7, $8, {at}, {at})"
    ))
    .bind(id)
    .bind(format!("authored repair claim {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(current)
    .bind(owner)
    .bind(supersedes)
    .bind(properties)
    .bind(visibility)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("seed claim at {at}: {e}"));
    id
}

/// Retire `retired` into `into` the way a dedup or merge records it: its own
/// `supersedes` names the survivor.
async fn retire_into(pool: &PgPool, retired: Uuid, into: Uuid, properties: serde_json::Value) {
    sqlx::query(
        "UPDATE claims SET supersedes = $2, is_current = false, \
                properties = properties || $3 WHERE id = $1",
    )
    .bind(retired)
    .bind(into)
    .bind(properties)
    .execute(pool)
    .await
    .expect("retire into survivor");
}

async fn retire(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("retire predecessor");
}

/// An agent -> claim edge created `at`.
async fn edge(
    pool: &PgPool,
    source: Uuid,
    source_type: &str,
    target: Uuid,
    relationship: &str,
    at: &str,
    properties: serde_json::Value,
) -> Uuid {
    sqlx::query_scalar(&format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, created_at) \
         VALUES ($1, $2, $3, 'claim', $4, $5, {at}) RETURNING id"
    ))
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(relationship)
    .bind(properties)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge at {at}: {e}"))
}

/// An edge onto a claim created `at`, written under the owning act's
/// declaration `setting` (migrations 208, 369 and 399 refuse their reserved
/// keys and labels otherwise, on every role).
#[allow(clippy::too_many_arguments)]
async fn declared_edge(
    pool: &PgPool,
    setting: &str,
    (source, source_type): (Uuid, &str),
    target: Uuid,
    relationship: &str,
    at: &str,
    properties: serde_json::Value,
    labels: &[&str],
) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(&format!("SET LOCAL {setting} = 'on'"))
        .execute(&mut *tx)
        .await
        .expect("declare the act");
    let id = sqlx::query_scalar(&format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, labels, created_at) \
         VALUES ($1, $2, $3, 'claim', $4, $5, $6, {at}) RETURNING id"
    ))
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(relationship)
    .bind(properties)
    .bind(labels.iter().map(|l| l.to_string()).collect::<Vec<_>>())
    .fetch_one(&mut *tx)
    .await
    .expect("declared edge");
    tx.commit().await.expect("commit");
    id
}

async fn authored(pool: &PgPool, agent: Uuid, target: Uuid, at: &str) -> Uuid {
    edge(
        pool,
        agent,
        "agent",
        target,
        "AUTHORED",
        at,
        serde_json::json!({}),
    )
    .await
}

/// What a pre-K1 cascade did to the edge: re-point it in place.
async fn move_edge(pool: &PgPool, edge: Uuid, to: Uuid) {
    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(to)
        .execute(pool)
        .await
        .expect("move edge");
}

/// Every edge row, in id order: the whole table a repair may touch.
async fn edge_table(pool: &PgPool) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT to_jsonb(e) FROM edges e ORDER BY e.id")
        .fetch_all(pool)
        .await
        .expect("edge table")
}

async fn backup_exists(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, Option<String>>("SELECT to_regclass($1)::text")
        .bind(BACKUP)
        .fetch_one(pool)
        .await
        .expect("to_regclass")
        .is_some()
}

/// One listed census row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    arm: String,
    cause: String,
    resolution: String,
    original: Option<Uuid>,
    /// The reported candidate originals and their authors, in candidate-id
    /// order (`author_mismatch` and `ambiguous` rows only).
    candidates: Option<Vec<Uuid>>,
    candidate_authors: Option<Vec<Uuid>>,
    state: String,
}

/// Run the repair on its own connection with the given session settings.
/// Returns the listed rows (by edge id) and the census fingerprint, or the
/// database error.
async fn run(
    pool: &PgPool,
    settings: &[(&str, &str)],
) -> Result<(BTreeMap<Uuid, Listed>, Option<String>), sqlx::Error> {
    let mut sql = String::new();
    for (k, v) in settings {
        sql.push_str(&format!("SET authored_repair.{k} = '{v}';\n"));
    }
    sql.push_str(&runbook(REPAIR));
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let out = sqlx::raw_sql(&sql).fetch_all(&mut conn).await;
    let out = match out {
        Ok(rows) => {
            let mut listed = BTreeMap::new();
            let mut fingerprint = None;
            for r in rows {
                fingerprint = Some(r.get::<String, _>("census_fingerprint"));
                listed.insert(
                    r.get::<Uuid, _>("edge_id"),
                    Listed {
                        arm: r.get("arm"),
                        cause: r.get("cause"),
                        resolution: r.get("resolution"),
                        original: r.get("original_id"),
                        candidates: r.get("candidate_ids"),
                        candidate_authors: r.get("candidate_authors"),
                        state: r.get("state"),
                    },
                );
            }
            Ok((listed, fingerprint))
        }
        Err(e) => {
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut conn).await;
            Err(e)
        }
    };
    use sqlx::Connection;
    conn.close().await.expect("close");
    out
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.into_owned()))
}

async fn verify(pool: &PgPool, edge: Uuid) -> EdgeSignatureCheck {
    let viewer = fixture::public_viewer(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    EdgeSignatureRepository::verify_conn(&mut conn, &viewer, edge)
        .await
        .expect("verify")
        .expect("the edge is readable")
}

/// In-force AUTHORED edges `source -> target`.
async fn in_force_authored(pool: &PgPool, source: Uuid, target: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT to_jsonb(e) FROM edges e \
          WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'AUTHORED' \
            AND (e.valid_to IS NULL OR e.valid_to > now()) ORDER BY e.id",
    )
    .bind(source)
    .bind(target)
    .fetch_all(pool)
    .await
    .expect("in-force authored")
}

fn listed(arm: &str, cause: &str, resolution: &str, original: Option<Uuid>) -> Listed {
    Listed {
        arm: arm.into(),
        cause: cause.into(),
        resolution: resolution.into(),
        original,
        candidates: None,
        candidate_authors: None,
        state: "pending".into(),
    }
}

/// `l` with its reported `(candidate, author)` pairs, in candidate-id order.
fn with_candidates(mut l: Listed, pairs: &[(Uuid, Uuid)]) -> Listed {
    let mut pairs = pairs.to_vec();
    pairs.sort();
    l.candidates = Some(pairs.iter().map(|p| p.0).collect());
    l.candidate_authors = Some(pairs.iter().map(|p| p.1).collect());
    l
}

/// The planted graph and the census the runbook must report for it.
struct Fixture {
    a: Uuid,
    expected: BTreeMap<Uuid, Listed>,
    /// `(moved edge, original claim)` of every `restore` row.
    restores: Vec<(Uuid, Uuid)>,
    /// `(moved edge, original claim)` of the `retire_only` row.
    retire_only: (Uuid, Uuid),
    signed: Uuid,
}

async fn plant(pool: &PgPool) -> Fixture {
    let (a, _) = fixture::seed_agent_with_group(pool, "authored-repair-a").await;
    let (b, _) = fixture::seed_agent_with_group(pool, "authored-repair-b").await;
    let none = serde_json::json!({});
    let h = |n: i64| format!("now() - interval '{n} hours'");
    let mut expected = BTreeMap::new();
    let mut restores = Vec::new();

    // 1. Supersede, one hop: A wrote X; B's successor X1 took A's edge.
    let x = claim(pool, a, &h(100), None, true, none.clone()).await;
    let e_sup = authored(pool, a, x, &h(99)).await;
    let x1 = claim(pool, b, &h(50), Some(x), true, none.clone()).await;
    retire(pool, x).await;
    move_edge(pool, e_sup, x1).await;
    expected.insert(
        e_sup,
        listed("target_newer", "supersede", "restore", Some(x)),
    );
    restores.push((e_sup, x));

    // Rows beside it the census must not take, each otherwise a move onto X1:
    // a corroboration, a legacy re-assertion, the supersession's act edge
    // (older than X1, so only its key keeps it out) and a retired edge.
    for props in [
        serde_json::json!({"corroboration": true}),
        serde_json::json!({"was_created": false}),
    ] {
        let id = edge(pool, b, "agent", x, "AUTHORED", &h(98), props).await;
        move_edge(pool, id, x1).await;
    }
    declared_edge(
        pool,
        "epigraph.supersede_act_edge",
        (b, "agent"),
        x1,
        "AUTHORED",
        &h(98),
        serde_json::json!({"supersede_act": "supersede_claim"}),
        &[],
    )
    .await;
    let retired = authored(pool, b, x, &h(98)).await;
    move_edge(pool, retired, x1).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(retired)
        .execute(pool)
        .await
        .unwrap();

    // 2. Supersede, two hops: Y -> Y1 -> Y2, the edge carried to the head.
    let y = claim(pool, a, &h(100), None, true, none.clone()).await;
    let e_two = authored(pool, a, y, &h(99)).await;
    let y1 = claim(pool, b, &h(60), Some(y), true, none.clone()).await;
    retire(pool, y).await;
    let y2 = claim(pool, b, &h(30), Some(y1), true, none.clone()).await;
    retire(pool, y1).await;
    move_edge(pool, e_two, y2).await;
    expected.insert(
        e_two,
        listed("target_newer", "supersede", "restore", Some(y)),
    );
    restores.push((e_two, y));

    // 3. Dedup, marked by `deduped_into`: A's D retired into B's newer C.
    let d = claim(pool, a, &h(100), None, true, none.clone()).await;
    let e_dedup = authored(pool, a, d, &h(99)).await;
    let c = claim(pool, b, &h(40), None, true, none.clone()).await;
    retire_into(
        pool,
        d,
        c,
        serde_json::json!({"deduped_into": c.to_string()}),
    )
    .await;
    move_edge(pool, e_dedup, c).await;
    expected.insert(e_dedup, listed("target_newer", "dedup", "restore", Some(d)));
    restores.push((e_dedup, d));

    // 3b. Dedup, marked only by the identity edge (same_as carrying `dedup`).
    let d2 = claim(pool, a, &h(100), None, true, none.clone()).await;
    let e_ident = authored(pool, a, d2, &h(99)).await;
    let c2 = claim(pool, b, &h(40), None, true, none.clone()).await;
    retire_into(pool, d2, c2, none.clone()).await;
    declared_edge(
        pool,
        "epigraph.dedup_identity_edge",
        (d2, "claim"),
        c2,
        "same_as",
        "now()",
        serde_json::json!({"dedup": {"tool": "fixture"}}),
        &[],
    )
    .await;
    move_edge(pool, e_ident, c2).await;
    expected.insert(
        e_ident,
        listed("target_newer", "dedup", "restore", Some(d2)),
    );
    restores.push((e_ident, d2));

    // 4. Consolidate: A's S1 and B's S2 merged into M; A's edge on M goes
    //    back to S1, the source A wrote.
    let s1 = claim(pool, a, &h(100), None, true, none.clone()).await;
    let s2 = claim(pool, b, &h(100), None, true, none.clone()).await;
    let e_merge = authored(pool, a, s1, &h(99)).await;
    let m = claim(
        pool,
        b,
        &h(20),
        None,
        true,
        serde_json::json!({"merge": {"mode": "merge",
                                     "merged_from": [s1.to_string(), s2.to_string()]}}),
    )
    .await;
    retire_into(pool, s1, m, none.clone()).await;
    retire_into(pool, s2, m, none.clone()).await;
    move_edge(pool, e_merge, m).await;
    expected.insert(
        e_merge,
        listed("target_newer", "consolidate", "restore", Some(s1)),
    );
    restores.push((e_merge, s1));

    // 5. Ambiguous: both merge sources are A's. Never guessed.
    let s3 = claim(pool, a, &h(100), None, true, none.clone()).await;
    let s4 = claim(pool, a, &h(100), None, true, none.clone()).await;
    let e_amb = authored(pool, a, s3, &h(99)).await;
    let m2 = claim(
        pool,
        b,
        &h(20),
        None,
        true,
        serde_json::json!({"merge": {"mode": "merge",
                                     "merged_from": [s3.to_string(), s4.to_string()]}}),
    )
    .await;
    retire_into(pool, s3, m2, none.clone()).await;
    retire_into(pool, s4, m2, none.clone()).await;
    move_edge(pool, e_amb, m2).await;
    expected.insert(
        e_amb,
        with_candidates(
            listed("target_newer", "consolidate", "ambiguous", None),
            &[(s3, a), (s4, a)],
        ),
    );

    // 6. Unknown: the target replaced nothing the graph names.
    let z = claim(pool, b, &h(10), None, true, none.clone()).await;
    let e_unknown = authored(pool, a, z, &h(50)).await;
    expected.insert(
        e_unknown,
        listed("target_newer", "unknown", "no_original", None),
    );

    // 7. Retire only: A still holds its own edge on P, and a second one was
    //    carried to P1. Retire the moved one; insert nothing.
    let p = claim(pool, a, &h(100), None, true, none.clone()).await;
    let _kept = authored(pool, a, p, &h(99)).await;
    let e_dup = authored(pool, a, p, &h(98)).await;
    let p1 = claim(pool, b, &h(30), Some(p), true, none.clone()).await;
    retire(pool, p).await;
    move_edge(pool, e_dup, p1).await;
    expected.insert(
        e_dup,
        listed("target_newer", "supersede", "retire_only", Some(p)),
    );

    // 8. Clock noise: the claim-writing act's claim is 500 ms newer than its
    //    edge (same author, no properties). Excluded. Two seconds is not noise,
    //    but the edge sits on a claim its source wrote: reported, never applied.
    let noise_edge_at = "now() - interval '5 hours'";
    let w = claim(
        pool,
        a,
        "now() - interval '5 hours' + interval '500 milliseconds'",
        None,
        true,
        none.clone(),
    )
    .await;
    authored(pool, a, w, noise_edge_at).await;
    let w2 = claim(
        pool,
        a,
        "now() - interval '4 hours' + interval '2 seconds'",
        None,
        true,
        none.clone(),
    )
    .await;
    let e_two_s = authored(pool, a, w2, "now() - interval '4 hours'").await;
    expected.insert(
        e_two_s,
        listed("target_newer", "unknown", "own_claim", None),
    );

    // 9. Older survivor (report only): A's newer duplicate OD was retired into
    //    B's OLDER canonical OC, and A's edge sits on OC. No timestamp shows it.
    let oc = claim(pool, b, &h(80), None, true, none.clone()).await;
    let od = claim(pool, a, &h(40), None, true, none.clone()).await;
    let e_older = authored(pool, a, od, &h(40)).await;
    retire_into(
        pool,
        od,
        oc,
        serde_json::json!({"deduped_into": oc.to_string()}),
    )
    .await;
    move_edge(pool, e_older, oc).await;
    expected.insert(
        e_older,
        listed("older_survivor", "dedup", "report_only", Some(od)),
    );

    // 10. A moved edge carrying an ingest-only label: its copy would be
    //     refused, so it is reported, never restored (nor does it abort a
    //     batch). Written on the successor directly: a move strips the label.
    let q = claim(pool, a, &h(100), None, true, none.clone()).await;
    let q1 = claim(pool, b, &h(30), Some(q), true, none.clone()).await;
    retire(pool, q).await;
    let e_marked = declared_edge(
        pool,
        "epigraph.ingest_written_edge",
        (a, "agent"),
        q1,
        "AUTHORED",
        &h(99),
        none.clone(),
        &["epigraph:ingest_written"],
    )
    .await;
    expected.insert(
        e_marked,
        listed("target_newer", "supersede", "reserved_marker", Some(q)),
    );

    // A's key signs the supersede row's moved edge, as a v1 attestation of the
    // row as it stands now.
    let signer = AgentSigner::from_bytes(&[0x2c; 32]).expect("signer");
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(a)
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the signer's key");
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let out =
        EdgeSignatureRepository::sign_created_edge_conn(&mut conn, &bypass, e_sup, &signer, a)
            .await
            .expect("sign");
    assert!(matches!(out, EdgeSignOutcome::Signed { .. }), "{out:?}");

    Fixture {
        a,
        expected,
        restores,
        retire_only: (e_dup, p),
        signed: e_sup,
    }
}

/// Dry run, gated apply in batches, census to 0, the signature check, and the
/// undo restoring the edge table.
#[sqlx::test(migrations = "../../migrations")]
async fn the_repair_restores_moved_authored_edges_and_its_undo_puts_them_back(pool: PgPool) {
    let f = plant(&pool).await;
    let before = edge_table(&pool).await;
    let signed_before = verify(&pool, f.signed).await;
    assert!(
        signed_before.signature_valid && signed_before.content_matches == Some(true),
        "fixture: the moved edge carries a valid v1 attestation: {signed_before:?}"
    );

    // The dry run lists exactly the moved edges and writes nothing.
    let (dry, fp) = run(&pool, &[]).await.expect("dry run");
    assert_eq!(dry, f.expected, "the dry run's census");
    let fp = fp.expect("a fingerprint");
    assert_eq!(
        edge_table(&pool).await,
        before,
        "the dry run changed an edge"
    );
    assert!(
        !backup_exists(&pool).await,
        "the dry run created the backup table"
    );

    // An apply without the dry run's fingerprint, or with another one, does
    // nothing.
    for settings in [
        vec![("apply", "on")],
        vec![
            ("apply", "on"),
            ("census", "0123456789abcdef0123456789abcdef"),
        ],
    ] {
        let err = run(&pool, &settings)
            .await
            .expect_err("an apply without the census fingerprint");
        assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{err}");
        assert_eq!(edge_table(&pool).await, before);
        assert!(!backup_exists(&pool).await);
    }

    // Apply in batches of two, each with the same fingerprint, until no
    // repairable row is pending.
    let repairable = f
        .expected
        .values()
        .filter(|l| l.resolution == "restore" || l.resolution == "retire_only")
        .count();
    assert_eq!(repairable, 6);
    let mut batches = 0;
    let after_apply = loop {
        let (rows, batch_fp) = run(
            &pool,
            &[("apply", "on"), ("census", fp.as_str()), ("batch", "2")],
        )
        .await
        .expect("apply a batch");
        batches += 1;
        assert_eq!(batch_fp.as_deref(), Some(fp.as_str()), "batch {batches}");
        let pending = rows
            .values()
            .filter(|l| {
                l.state == "pending" && (l.resolution == "restore" || l.resolution == "retire_only")
            })
            .count();
        assert_eq!(pending, repairable - 2 * batches, "after batch {batches}");
        if pending == 0 {
            break rows;
        }
        assert!(batches < 3, "the batches never finished");
    };
    assert_eq!(batches, 3);

    // Every repairable row is done; everything else is still listed, pending.
    let mut want = f.expected.clone();
    for l in want.values_mut() {
        if l.resolution == "restore" || l.resolution == "retire_only" {
            l.state = "done".into();
        }
    }
    assert_eq!(after_apply, want, "the census after the apply");
    let (again, again_fp) = run(&pool, &[]).await.expect("dry run after the apply");
    assert_eq!(again, want, "a fresh dry run after the apply");
    assert_eq!(again_fp.as_deref(), Some(fp.as_str()));

    // The edges: each moved edge retired by valid_to alone, each original
    // claim carrying one unsigned replacement with the moved row's attested
    // columns; the retire-only original keeps just its own edge.
    let now_rows: BTreeMap<String, serde_json::Value> = edge_table(&pool)
        .await
        .into_iter()
        .map(|r| (r["id"].as_str().unwrap().to_string(), r))
        .collect();
    let old_rows: BTreeMap<String, serde_json::Value> = before
        .iter()
        .map(|r| (r["id"].as_str().unwrap().to_string(), r.clone()))
        .collect();
    let mut moved: Vec<(Uuid, Uuid)> = f.restores.clone();
    moved.push(f.retire_only);
    for (edge_id, _) in &moved {
        let old = &old_rows[&edge_id.to_string()];
        let new = &now_rows[&edge_id.to_string()];
        assert!(new["valid_to"].is_string(), "{edge_id} is retired");
        let mut new_minus = new.clone();
        new_minus["valid_to"] = old["valid_to"].clone();
        assert_eq!(&new_minus, old, "{edge_id}: only valid_to changed");
    }
    for (edge_id, original) in &f.restores {
        let old = &old_rows[&edge_id.to_string()];
        let on_original = in_force_authored(&pool, f.a, *original).await;
        assert_eq!(on_original.len(), 1, "one replacement on {original}");
        let r = &on_original[0];
        assert_ne!(
            r["id"], old["id"],
            "a new row, not the moved one re-pointed"
        );
        for k in [
            "source_id",
            "relationship",
            "properties",
            "created_at",
            "valid_from",
        ] {
            assert_eq!(r[k], old[k], "replacement {k}");
        }
        assert!(r["valid_to"].is_null() && r["signature"].is_null());
        assert!(r["content_hash"].is_null());
    }
    let (_, p) = f.retire_only;
    assert_eq!(
        in_force_authored(&pool, f.a, p).await.len(),
        1,
        "retire only: the original keeps its own edge and gets no second one"
    );
    assert_eq!(
        now_rows.len(),
        before.len() + f.restores.len(),
        "the apply inserted exactly one row per restore"
    );
    let backed_up: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {BACKUP}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(backed_up, repairable as i64);

    let signed_after = verify(&pool, f.signed).await;
    assert_eq!(
        signed_after, signed_before,
        "retiring the signed moved edge changed what its signature verifies"
    );

    // The undo puts the edge table back, row for row, and is idempotent.
    for pass in ["undo", "undo again"] {
        sqlx::raw_sql(&runbook(UNDO))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{pass}: {e}"));
        assert_eq!(edge_table(&pool).await, before, "{pass}");
    }
    let left: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {BACKUP}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0, "the undo emptied the backup table");
    assert_eq!(verify(&pool, f.signed).await, signed_before);
    let (undone, undone_fp) = run(&pool, &[]).await.expect("dry run after the undo");
    assert_eq!(undone, f.expected, "the census is back as it was");
    assert_eq!(undone_fp.as_deref(), Some(fp.as_str()));
}

/// The undo leaves a repair that changed since the apply alone (here its
/// replacement was retired), so the agent is never credited twice, and keeps
/// its backup row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_skips_a_repair_that_changed_since_the_apply(pool: PgPool) {
    let f = plant(&pool).await;
    let (_, fp) = run(&pool, &[]).await.expect("dry run");
    let fp = fp.expect("fingerprint");
    run(
        &pool,
        &[("apply", "on"), ("census", fp.as_str()), ("batch", "100")],
    )
    .await
    .expect("apply");

    let (moved, original) = f.restores[0];
    let replacement: Uuid = sqlx::query_scalar(&format!(
        "SELECT replacement_edge_id FROM {BACKUP} WHERE edge_id = $1"
    ))
    .bind(moved)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(replacement)
        .execute(&pool)
        .await
        .unwrap();

    sqlx::raw_sql(&runbook(UNDO))
        .execute(&pool)
        .await
        .expect("undo");
    let kept: Vec<Uuid> = sqlx::query_scalar(&format!("SELECT edge_id FROM {BACKUP}"))
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(kept, vec![moved], "only the changed repair stays recorded");
    let moved_valid_to: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT valid_to FROM edges WHERE id = $1")
            .bind(moved)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        moved_valid_to.is_some(),
        "the changed repair's moved edge stays retired"
    );
    assert!(in_force_authored(&pool, f.a, original).await.is_empty());
    for (other, other_original) in &f.restores[1..] {
        let v: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT valid_to FROM edges WHERE id = $1")
                .bind(other)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(v.is_none(), "{other} is back in force");
        assert!(in_force_authored(&pool, f.a, *other_original)
            .await
            .is_empty());
    }
}

/// Both files refuse a role row-level security applies to (the census would
/// silently cover only what it can read), and a mistyped apply flag is an
/// error, never a silent dry run.
#[sqlx::test(migrations = "../../migrations")]
async fn the_runbooks_refuse_an_rls_role_and_a_mistyped_flag(pool: PgPool) {
    let f = plant(&pool).await;
    let before = edge_table(&pool).await;
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    for name in [REPAIR, UNDO] {
        let err = sqlx::raw_sql(&runbook(name))
            .execute(&app)
            .await
            .expect_err("an RLS-subject role must be refused");
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{name}: {err}");
        assert!(
            err.to_string()
                .contains("run on the migration (superuser) DSN"),
            "{name}: refused by the runbook's own guard: {err}"
        );
    }
    app.close().await;

    for settings in [vec![("apply", "yes")], vec![("batch", "0")]] {
        let err = run(&pool, &settings).await.expect_err("a bad setting");
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("22023"),
            "{settings:?}: {err}"
        );
    }
    assert_eq!(edge_table(&pool).await, before);
    assert!(!backup_exists(&pool).await);
    assert!(!f.expected.is_empty());
}

/// `(visibility, owner, co-owner, declared owner, declared co-owner)` of an
/// edge.
type Tenancy = (String, Uuid, Option<Uuid>, Option<Uuid>, Option<Uuid>);

async fn tenancy(pool: &PgPool, edge: Uuid) -> Tenancy {
    let r = sqlx::query(
        "SELECT visibility::text AS v, owner_group_id, co_owner_group_id, \
                declared_owner_group_id, declared_co_owner_group_id \
           FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge tenancy");
    (
        r.get("v"),
        r.get("owner_group_id"),
        r.get("co_owner_group_id"),
        r.get("declared_owner_group_id"),
        r.get("declared_co_owner_group_id"),
    )
}

/// The tenancy a fresh `source -> target` AUTHORED INSERT derives, read inside
/// a transaction that is rolled back.
async fn fresh_tenancy(pool: &PgPool, source: Uuid, target: Uuid) -> Tenancy {
    let mut tx = pool.begin().await.expect("begin");
    let r = sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED') \
         RETURNING visibility::text AS v, owner_group_id, co_owner_group_id, \
                   declared_owner_group_id, declared_co_owner_group_id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&mut *tx)
    .await
    .expect("fresh edge");
    let t = (
        r.get("v"),
        r.get("owner_group_id"),
        r.get("co_owner_group_id"),
        r.get("declared_owner_group_id"),
        r.get("declared_co_owner_group_id"),
    );
    tx.rollback().await.expect("rollback");
    t
}

/// Whether the anonymous public viewer can read the edge.
async fn publicly_readable(pool: &PgPool, edge: Uuid) -> bool {
    let viewer = fixture::public_viewer(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    EdgeSignatureRepository::verify_conn(&mut conn, &viewer, edge)
        .await
        .expect("verify")
        .is_some()
}

async fn apply_all(pool: &PgPool, fp: &str) -> BTreeMap<Uuid, Listed> {
    run(pool, &[("apply", "on"), ("census", fp), ("batch", "100")])
        .await
        .expect("apply")
        .0
}

/// The replacement takes the tenancy a fresh INSERT of the edge on the
/// original claim derives, never the moved row's tuple: a public original
/// whose group-private successor took the edge gets its credit back in public,
/// a recorded declaration survives, a group-private original stays so, and a
/// declared row onto an original that is no longer public is only reported.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replacement_takes_the_tenancy_a_fresh_insert_derives(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "authored-repair-ta").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "authored-repair-tb").await;
    let (_, gd) = fixture::seed_agent_with_group(&pool, "authored-repair-td").await;
    let world = fixture::world_group(&pool).await;
    let none = serde_json::json!({});
    let h = |n: i64| format!("now() - interval '{n} hours'");
    let mut expected = BTreeMap::new();

    // P. A's public X; B's successor X1, private to B's group, took A's edge.
    let x = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_pub = authored(&pool, a, x, &h(99)).await;
    let x1 = claim_owned(&pool, b, &h(50), Some(x), true, none.clone(), Some(gb)).await;
    retire(&pool, x).await;
    move_edge(&pool, e_pub, x1).await;
    assert_eq!(
        tenancy(&pool, e_pub).await,
        ("group".into(), gb, None, None, None),
        "fixture: the move made the edge private to B's group, with no declaration"
    );
    expected.insert(
        e_pub,
        listed("target_newer", "supersede", "restore", Some(x)),
    );

    // D. An edge DECLARED private to gd between two public endpoints, then
    //    carried onto a public successor: the declaration is its record.
    let y = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_decl: Uuid = sqlx::query_scalar(&format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, visibility, owner_group_id, created_at) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', '{{}}', 'group', $3, {}) RETURNING id",
        h(99)
    ))
    .bind(a)
    .bind(y)
    .bind(gd)
    .fetch_one(&pool)
    .await
    .expect("declared edge");
    assert_eq!(
        tenancy(&pool, e_decl).await,
        ("group".into(), gd, None, Some(gd), None),
        "fixture: the edge records its declaration"
    );
    let y1 = claim(&pool, b, &h(50), Some(y), true, none.clone()).await;
    retire(&pool, y).await;
    move_edge(&pool, e_decl, y1).await;
    assert_eq!(tenancy(&pool, e_decl).await.3, Some(gd), "fixture");
    expected.insert(
        e_decl,
        listed("target_newer", "supersede", "restore", Some(y)),
    );

    // G. A's Z, private to A's group; B's successor (private to B's group:
    //    a successor of a private claim may not be public) took the edge.
    let z = claim_owned(&pool, a, &h(100), None, true, none.clone(), Some(ga)).await;
    let e_grp = authored(&pool, a, z, &h(99)).await;
    let z1 = claim_owned(&pool, b, &h(50), Some(z), true, none.clone(), Some(gb)).await;
    retire(&pool, z).await;
    move_edge(&pool, e_grp, z1).await;
    expected.insert(
        e_grp,
        listed("target_newer", "supersede", "restore", Some(z)),
    );

    // E. An edge declared private to gd while A's W was public; W was then
    //    made private to A's group and B's private successor took the edge. A
    //    fresh INSERT on a private original keeps the declaration (450) but
    //    can be refused for want of room, so the row is reported, never
    //    applied.
    let w = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_dpriv: Uuid = sqlx::query_scalar(&format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, visibility, owner_group_id, created_at) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', '{{}}', 'group', $3, {}) RETURNING id",
        h(99)
    ))
    .bind(a)
    .bind(w)
    .bind(gd)
    .fetch_one(&pool)
    .await
    .expect("declared edge");
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(w)
        .bind(ga)
        .execute(&pool)
        .await
        .expect("make W private");
    let w1 = claim_owned(&pool, b, &h(50), Some(w), true, none.clone(), Some(gb)).await;
    retire(&pool, w).await;
    move_edge(&pool, e_dpriv, w1).await;
    assert_eq!(tenancy(&pool, e_dpriv).await.3, Some(gd), "fixture");
    expected.insert(
        e_dpriv,
        listed("target_newer", "supersede", "declared_private", Some(w)),
    );

    let want_pub = fresh_tenancy(&pool, a, x).await;
    assert_eq!(want_pub, ("public".into(), world, None, None, None));
    let want_grp = fresh_tenancy(&pool, a, z).await;
    assert_eq!(want_grp, ("group".into(), ga, None, None, None));

    let (dry, fp) = run(&pool, &[]).await.expect("dry run");
    assert_eq!(dry, expected, "the dry run's census");
    apply_all(&pool, &fp.expect("fingerprint")).await;

    let replacement = |rows: Vec<serde_json::Value>| -> Uuid {
        assert_eq!(rows.len(), 1, "one replacement: {rows:?}");
        rows[0]["id"].as_str().unwrap().parse().unwrap()
    };
    let r_pub = replacement(in_force_authored(&pool, a, x).await);
    assert_eq!(
        tenancy(&pool, r_pub).await,
        want_pub,
        "the restored credit on a public claim takes a fresh INSERT's tenancy"
    );
    assert!(
        publicly_readable(&pool, r_pub).await,
        "the restored credit on a public claim is public"
    );
    let r_decl = replacement(in_force_authored(&pool, a, y).await);
    assert_eq!(
        tenancy(&pool, r_decl).await,
        ("group".into(), gd, None, Some(gd), None),
        "a recorded declaration survives the repair"
    );
    assert!(
        in_force_authored(&pool, a, w).await.is_empty(),
        "a declared row onto a private original is not restored"
    );
    let r_grp = replacement(in_force_authored(&pool, a, z).await);
    assert_eq!(tenancy(&pool, r_grp).await, want_grp);
    assert!(!publicly_readable(&pool, r_grp).await);
}

/// Two moved edges of one agent that go back to the same claim: one restores
/// and one retires only, decided by edge id, so an apply one row per batch
/// takes the dry run's fingerprint on every batch and writes one replacement;
/// a reserved-marker sibling stays reported throughout.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_original_resolves_the_same_in_every_batch(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "authored-repair-sa").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "authored-repair-sb").await;
    let none = serde_json::json!({});
    let h = |n: i64| format!("now() - interval '{n} hours'");
    let x = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e1 = authored(&pool, a, x, &h(99)).await;
    let e2 = authored(&pool, a, x, &h(98)).await;
    let x1 = claim(&pool, b, &h(50), Some(x), true, none.clone()).await;
    retire(&pool, x).await;
    move_edge(&pool, e1, x1).await;
    move_edge(&pool, e2, x1).await;
    // A third, carrying an ingest-only label, is reported and never copied;
    // the replacement the first batch writes must not turn it into a
    // retire-only row between batches.
    let e_marked = declared_edge(
        &pool,
        "epigraph.ingest_written_edge",
        (a, "agent"),
        x1,
        "AUTHORED",
        &h(97),
        none.clone(),
        &["epigraph:ingest_written"],
    )
    .await;
    let (low, high) = if e1 < e2 { (e1, e2) } else { (e2, e1) };
    let expected = BTreeMap::from([
        (
            e_marked,
            listed("target_newer", "supersede", "reserved_marker", Some(x)),
        ),
        (low, listed("target_newer", "supersede", "restore", Some(x))),
        (
            high,
            listed("target_newer", "supersede", "retire_only", Some(x)),
        ),
    ]);

    let (dry, fp) = run(&pool, &[]).await.expect("dry run");
    assert_eq!(dry, expected, "the dry run's census");
    let fp = fp.expect("fingerprint");
    for batch in 1..=2 {
        let (rows, batch_fp) = run(
            &pool,
            &[("apply", "on"), ("census", fp.as_str()), ("batch", "1")],
        )
        .await
        .unwrap_or_else(|e| panic!("batch {batch} with the dry run's fingerprint: {e}"));
        assert_eq!(batch_fp.as_deref(), Some(fp.as_str()), "batch {batch}");
        let done = rows.values().filter(|l| l.state == "done").count();
        assert_eq!(done, batch, "after batch {batch}");
    }
    let mut want = expected.clone();
    for (id, l) in want.iter_mut() {
        if *id != e_marked {
            l.state = "done".into();
        }
    }
    let (again, again_fp) = run(&pool, &[]).await.expect("dry run after");
    assert_eq!(again, want);
    assert_eq!(again_fp.as_deref(), Some(fp.as_str()));
    assert_eq!(
        in_force_authored(&pool, a, x).await.len(),
        1,
        "the agent's credit on X is restored once"
    );
    let left_on_x1: Vec<String> = in_force_authored(&pool, a, x1)
        .await
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        left_on_x1,
        vec![e_marked.to_string()],
        "only the reported row stays on X1"
    );
}

/// The retirement record's kind alone marks a dedup (`identity`) or a merge
/// (`merge`); and a duplicate that still carries its agent's own AUTHORED
/// edge is no older-survivor candidate.
#[sqlx::test(migrations = "../../migrations")]
async fn the_retired_kind_marks_dedup_and_merge_moves(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "authored-repair-ka").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "authored-repair-kb").await;
    let none = serde_json::json!({});
    let h = |n: i64| format!("now() - interval '{n} hours'");
    let kind = |id: Uuid, k: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE claims SET retired_kind = $2 WHERE id = $1")
                .bind(id)
                .bind(k)
                .execute(&pool)
                .await
                .expect("retired_kind");
        }
    };
    let mut expected = BTreeMap::new();

    // A's D retired into B's newer C, marked only by retired_kind 'identity'.
    let d = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_dedup = authored(&pool, a, d, &h(99)).await;
    let c = claim(&pool, b, &h(40), None, true, none.clone()).await;
    retire_into(&pool, d, c, none.clone()).await;
    kind(d, "identity").await;
    move_edge(&pool, e_dedup, c).await;
    expected.insert(e_dedup, listed("target_newer", "dedup", "restore", Some(d)));

    // A's S retired into B's newer M, marked only by retired_kind 'merge'.
    let s = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_merge = authored(&pool, a, s, &h(99)).await;
    let m = claim(&pool, b, &h(20), None, true, none.clone()).await;
    retire_into(&pool, s, m, none.clone()).await;
    kind(s, "merge").await;
    move_edge(&pool, e_merge, m).await;
    expected.insert(
        e_merge,
        listed("target_newer", "consolidate", "restore", Some(s)),
    );

    // A's newer duplicate OD retired into B's older OC with A's edge on OC,
    // but A still holds its own AUTHORED edge on OD: not a candidate.
    let oc = claim(&pool, b, &h(80), None, true, none.clone()).await;
    let od = claim(&pool, a, &h(40), None, true, none.clone()).await;
    let e_on_oc = authored(&pool, a, od, &h(40)).await;
    authored(&pool, a, od, &h(39)).await;
    retire_into(
        &pool,
        od,
        oc,
        serde_json::json!({"deduped_into": oc.to_string()}),
    )
    .await;
    move_edge(&pool, e_on_oc, oc).await;

    let (dry, _) = run(&pool, &[]).await.expect("dry run");
    assert_eq!(dry, expected, "the dry run's census");
}

async fn claim_row(pool: &PgPool, id: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT to_jsonb(c) FROM claims c WHERE c.id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("claim row")
}

async fn edge_row(pool: &PgPool, id: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT to_jsonb(e) FROM edges e WHERE e.id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("edge row")
}

/// The repair only ever moves an agent's credit from a claim it did not write
/// back onto one it did. An edge that already sits on a claim its source
/// wrote (`own_claim`: a supersede carried A's edge from A's X onto A's own
/// successor Y) is reported and never retired, so Y keeps its authorship; an
/// edge whose sole candidate original another agent wrote (`author_mismatch`)
/// is reported and never restored onto it; both report rows list the
/// candidates the walk found. The author-matched restore beside them still
/// restores.
#[sqlx::test(migrations = "../../migrations")]
async fn own_claim_and_author_mismatch_rows_are_reported_and_never_applied(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "authored-repair-oa").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "authored-repair-ob").await;
    let none = serde_json::json!({});
    let h = |n: i64| format!("now() - interval '{n} hours'");

    // own_claim: A's X, superseded by A's own Y, which took A's edge.
    let x = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_own = authored(&pool, a, x, &h(99)).await;
    let y = claim(&pool, a, &h(50), Some(x), true, none.clone()).await;
    retire(&pool, x).await;
    move_edge(&pool, e_own, y).await;

    // author_mismatch: A's edge on B's X2 (no corroboration marker), carried
    // onto B's successor X3. The only candidate original is B's.
    let x2 = claim(&pool, b, &h(100), None, true, none.clone()).await;
    let e_mis = authored(&pool, a, x2, &h(99)).await;
    let x3 = claim(&pool, b, &h(50), Some(x2), true, none.clone()).await;
    retire(&pool, x2).await;
    move_edge(&pool, e_mis, x3).await;

    // ambiguous with no candidate by A: B's S1 and S2 merged into B's M,
    // which took A's edge on S1.
    let s1 = claim(&pool, b, &h(100), None, true, none.clone()).await;
    let s2 = claim(&pool, b, &h(100), None, true, none.clone()).await;
    let e_amb = authored(&pool, a, s1, &h(99)).await;
    let m = claim(&pool, b, &h(20), None, true, none.clone()).await;
    for s in [s1, s2] {
        retire_into(&pool, s, m, none.clone()).await;
        merge_kind(&pool, s).await;
    }
    move_edge(&pool, e_amb, m).await;

    // The control: A's X4, superseded by B's X5, which took A's edge.
    let x4 = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e_ctl = authored(&pool, a, x4, &h(99)).await;
    let x5 = claim(&pool, b, &h(50), Some(x4), true, none.clone()).await;
    retire(&pool, x4).await;
    move_edge(&pool, e_ctl, x5).await;

    let expected = BTreeMap::from([
        (
            e_own,
            listed("target_newer", "supersede", "own_claim", Some(x)),
        ),
        (
            e_mis,
            with_candidates(
                listed("target_newer", "supersede", "author_mismatch", None),
                &[(x2, b)],
            ),
        ),
        (
            e_amb,
            with_candidates(
                listed("target_newer", "consolidate", "ambiguous", None),
                &[(s1, b), (s2, b)],
            ),
        ),
        (
            e_ctl,
            listed("target_newer", "supersede", "restore", Some(x4)),
        ),
    ]);
    let before = edge_table(&pool).await;
    let own_before = edge_row(&pool, e_own).await;
    let mis_before = edge_row(&pool, e_mis).await;
    let amb_before = edge_row(&pool, e_amb).await;
    let y_before = claim_row(&pool, y).await;
    let x3_before = claim_row(&pool, x3).await;

    let (dry, fp) = run(&pool, &[]).await.expect("dry run");
    assert_eq!(dry, expected, "the dry run's census");
    let fp = fp.expect("fingerprint");
    let after = apply_all(&pool, &fp).await;

    // The control restored.
    assert_eq!(after[&e_ctl].state, "done");
    assert_eq!(
        in_force_authored(&pool, a, x4).await.len(),
        1,
        "the author-matched row restores onto the claim its source wrote"
    );
    assert!(in_force_authored(&pool, a, x5).await.is_empty());

    // own_claim: the edge and its target are untouched, and X gets nothing.
    assert_eq!(after[&e_own], expected[&e_own], "own_claim stays pending");
    assert_eq!(
        edge_row(&pool, e_own).await,
        own_before,
        "an own_claim edge is never retired"
    );
    assert_eq!(
        claim_row(&pool, y).await,
        y_before,
        "its target is untouched"
    );
    assert_eq!(
        in_force_authored(&pool, a, y).await,
        vec![own_before],
        "Y keeps its author's AUTHORED edge"
    );
    assert!(
        in_force_authored(&pool, a, x).await.is_empty(),
        "nothing is written onto X"
    );

    // author_mismatch: never restored onto B's claim, never retired.
    assert_eq!(
        after[&e_mis], expected[&e_mis],
        "author_mismatch stays pending"
    );
    assert_eq!(
        edge_row(&pool, e_mis).await,
        mis_before,
        "an author_mismatch edge is never retired"
    );
    assert_eq!(claim_row(&pool, x3).await, x3_before);

    // ambiguous: its candidates are reported, nothing is applied.
    assert_eq!(after[&e_amb], expected[&e_amb], "ambiguous stays pending");
    assert_eq!(edge_row(&pool, e_amb).await, amb_before);
    for s in [s1, s2] {
        assert!(in_force_authored(&pool, a, s).await.is_empty());
    }
    assert!(
        in_force_authored(&pool, a, x2).await.is_empty(),
        "A is never credited with B's claim"
    );

    assert_eq!(
        edge_table(&pool).await.len(),
        before.len() + 1,
        "the apply inserted only the control's replacement"
    );
    let backed_up: Vec<Uuid> = sqlx::query_scalar(&format!("SELECT edge_id FROM {BACKUP}"))
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(backed_up, vec![e_ctl], "only the control was applied");

    // A fresh dry run takes the same fingerprint and still lists both.
    let (again, again_fp) = run(&pool, &[]).await.expect("dry run after the apply");
    assert_eq!(again_fp.as_deref(), Some(fp.as_str()));
    assert_eq!(again[&e_own], expected[&e_own]);
    assert_eq!(again[&e_mis], expected[&e_mis]);
    assert_eq!(again[&e_amb], expected[&e_amb]);

    // The reported candidates are in the fingerprint: a third merge source
    // changes only the ambiguous row's candidates, and the fingerprint.
    let s3 = claim(&pool, b, &h(100), None, true, none.clone()).await;
    retire_into(&pool, s3, m, none.clone()).await;
    merge_kind(&pool, s3).await;
    let (third, third_fp) = run(&pool, &[]).await.expect("dry run with a third source");
    assert_eq!(
        third[&e_amb],
        with_candidates(
            listed("target_newer", "consolidate", "ambiguous", None),
            &[(s1, b), (s2, b), (s3, b)],
        )
    );
    assert_ne!(
        third_fp.as_deref(),
        Some(fp.as_str()),
        "a changed candidate set changes the fingerprint"
    );
}

async fn merge_kind(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE claims SET retired_kind = 'merge' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("retired_kind");
}

/// An `own_claim` edge is never retired, so it counts as the agent's
/// standing credit on its claim: a second moved edge going back to that claim
/// retires only, and the claim keeps exactly one AUTHORED edge of its source.
#[sqlx::test(migrations = "../../migrations")]
async fn an_own_claim_edge_on_the_original_makes_a_sibling_retire_only(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "authored-repair-ra").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "authored-repair-rb").await;
    let none = serde_json::json!({});
    let h = |n: i64| format!("now() - interval '{n} hours'");

    // A's X, superseded by A's own Y, which took A's edge e1 (own_claim).
    let x = claim(&pool, a, &h(100), None, true, none.clone()).await;
    let e1 = authored(&pool, a, x, &h(99)).await;
    let y = claim(&pool, a, &h(50), Some(x), true, none.clone()).await;
    retire(&pool, x).await;
    move_edge(&pool, e1, y).await;
    // A's e2, written on Y after Y existed, then carried onto B's successor Z.
    let e2 = authored(&pool, a, y, &h(40)).await;
    let z = claim(&pool, b, &h(20), Some(y), true, none.clone()).await;
    retire(&pool, y).await;
    move_edge(&pool, e2, z).await;

    let expected = BTreeMap::from([
        (
            e1,
            listed("target_newer", "supersede", "own_claim", Some(x)),
        ),
        (
            e2,
            listed("target_newer", "supersede", "retire_only", Some(y)),
        ),
    ]);
    let e1_before = edge_row(&pool, e1).await;

    let (dry, fp) = run(&pool, &[]).await.expect("dry run");
    assert_eq!(dry, expected, "the dry run's census");
    let after = apply_all(&pool, &fp.expect("fingerprint")).await;
    assert_eq!(after[&e2].state, "done");
    assert_eq!(after[&e1].state, "pending");

    assert_eq!(
        in_force_authored(&pool, a, y).await,
        vec![e1_before],
        "Y keeps exactly its own_claim edge: no second A edge is written onto it"
    );
    assert!(
        in_force_authored(&pool, a, z).await.is_empty(),
        "the moved edge on B's Z is retired"
    );
    let replacement: Option<Uuid> = sqlx::query_scalar(&format!(
        "SELECT replacement_edge_id FROM {BACKUP} WHERE edge_id = $1"
    ))
    .bind(e2)
    .fetch_one(&pool)
    .await
    .expect("e2 is backed up");
    assert!(replacement.is_none(), "retire_only writes no replacement");
}
