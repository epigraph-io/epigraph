//! `epigraph-operator type-retirements` / `reverse-retirement-types` (backlog
//! de65d02f, supersede phase 2, backfill B-1), through the binary on the
//! maintenance DSN against a fresh database.
//!
//! The fixture holds one retired, untyped claim per class the verb knows,
//! the rows it must leave for a person, a fork, a current claim carrying a
//! legacy dedup property (never selected), and an already-typed row (never
//! re-typed). Raw SQL builds the legacy shapes, since every act now writes
//! the record itself.
//!
//! All names are invented.

mod viewer_fixture;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

async fn run_op(pool: &PgPool, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-type-retirements-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// A claim of `group` by `agent`, current or retired, with the given
/// `supersedes`, truth and properties.
async fn claim(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    current: bool,
    supersedes: Option<Uuid>,
    truth: f64,
    props: serde_json::Value,
) -> Uuid {
    claim_vis(
        pool, agent, group, "group", current, supersedes, truth, props,
    )
    .await
}

/// [`claim`] with the given `visibility` (`group` or `public`).
#[allow(clippy::too_many_arguments)]
async fn claim_vis(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    visibility: &str,
    current: bool,
    supersedes: Option<Uuid>,
    truth: f64,
    props: serde_json::Value,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             supersedes, properties, visibility, owner_group_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $10, $9)",
    )
    .bind(id)
    .bind(format!("type-retirements fixture {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(truth)
    .bind(agent)
    .bind(current)
    .bind(supersedes)
    .bind(props)
    .bind(group)
    .bind(visibility)
    .execute(pool)
    .await
    .expect("fixture claim");
    id
}

fn none() -> serde_json::Value {
    serde_json::json!({})
}

/// An edge, in its own transaction declaring `setting` (a reserved key's
/// writer) when given. Returns its `created_at`.
async fn edge(
    pool: &PgPool,
    (src, src_type): (Uuid, &str),
    tgt: Uuid,
    rel: &str,
    props: Option<serde_json::Value>,
    setting: Option<&str>,
) -> DateTime<Utc> {
    let mut tx = pool.begin().await.expect("begin");
    if let Some(s) = setting {
        sqlx::query("SELECT set_config($1, 'on', true)")
            .bind(s)
            .execute(&mut *tx)
            .await
            .expect("declare");
    }
    let at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, 'claim', $4, COALESCE($5, '{}'::jsonb)) RETURNING created_at",
    )
    .bind(src)
    .bind(src_type)
    .bind(tgt)
    .bind(rel)
    .bind(props)
    .fetch_one(&mut *tx)
    .await
    .unwrap_or_else(|e| panic!("fixture edge {rel}: {e}"));
    tx.commit().await.expect("commit");
    at
}

async fn created_at(pool: &PgPool, id: Uuid) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT created_at FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("created_at")
}

/// `(retired_kind, retired_into, retired_at, retired_by)`.
type Rec = (
    Option<String>,
    Option<Uuid>,
    Option<DateTime<Utc>>,
    Option<Uuid>,
);

async fn rec(pool: &PgPool, id: Uuid) -> Rec {
    sqlx::query_as(
        "SELECT retired_kind, retired_into, retired_at, retired_by FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("record")
}

/// `(retired_cause, retired_on_behalf_of, retired_provenance)`.
type Extra = (Option<String>, Option<Uuid>, Option<String>);

async fn extra(pool: &PgPool, id: Uuid) -> Extra {
    sqlx::query_as(
        "SELECT retired_cause, retired_on_behalf_of, retired_provenance FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("record")
}

fn kind(k: &str, into: Option<Uuid>, at: Option<DateTime<Utc>>, by: Option<Uuid>) -> Rec {
    (Some(k.to_string()), into, at, by)
}

const UNTYPED: Rec = (None, None, None, None);

#[allow(dead_code)]
struct Fx {
    marker: Uuid,
    act_agent: Uuid,
    operator: Uuid,
    canonical: Uuid,
    id_edge: Uuid,
    id_edge_at: DateTime<Utc>,
    legacy: Uuid,
    legacy_no_pointer: Uuid,
    merged: Uuid,
    merge_src: Uuid,
    merge_at: DateTime<Utc>,
    rev_pred: Uuid,
    rev_succ: Uuid,
    col_pred: Uuid,
    col_succ: Uuid,
    fork_pred: Uuid,
    fork_reverted: Uuid,
    fork_current: Uuid,
    replaced: Uuid,
    replacer: Uuid,
    replaced_at: DateTime<Utc>,
    replaced_twice: Uuid,
    deprecated: Uuid,
    withdrawn_at: DateTime<Utc>,
    pointer_dedup: Uuid,
    unknown: Uuid,
    current_legacy: Uuid,
    already_typed: Uuid,
    ambiguous: Uuid,
}

impl Fx {
    /// Every retired, untyped row the run selects.
    fn selected(&self) -> Vec<Uuid> {
        vec![
            self.id_edge,
            self.legacy,
            self.legacy_no_pointer,
            self.merge_src,
            self.rev_pred,
            self.col_pred,
            self.fork_pred,
            self.fork_reverted,
            self.replaced,
            self.replaced_twice,
            self.deprecated,
            self.pointer_dedup,
            self.unknown,
            self.ambiguous,
        ]
    }
}

async fn seed(pool: &PgPool) -> Fx {
    let (a, g) = fixture::seed_agent_with_group(pool, "type-retirements").await;
    let (marker, _) = fixture::seed_agent_with_group(pool, "tr-marker").await;
    let (act_agent, _) = fixture::seed_agent_with_group(pool, "tr-act").await;
    let (operator, _) = fixture::seed_agent_with_group(pool, "tr-operator").await;
    let legacy_props = serde_json::json!({ "deduped_by": "fuzzy_dedup_claims" });

    // identity, with its dedup edge (who and when from the edge).
    let canonical = claim(pool, a, g, true, None, 0.5, none()).await;
    let id_edge = claim(pool, a, g, false, Some(canonical), 0.5, none()).await;
    let id_edge_at = edge(
        pool,
        (id_edge, "claim"),
        canonical,
        "same_as",
        Some(serde_json::json!({ "dedup": { "marked_by": marker, "tool": "fixture" } })),
        Some("epigraph.dedup_identity_edge"),
    )
    .await;
    // identity, a legacy raw-SQL mark (no edge: no who or when), and one
    // with no pointer at all (left for a person).
    let legacy = claim(
        pool,
        a,
        g,
        false,
        Some(canonical),
        0.5,
        legacy_props.clone(),
    )
    .await;
    let legacy_no_pointer = claim(pool, a, g, false, None, 0.5, legacy_props.clone()).await;
    // merge.
    let merged = claim(pool, a, g, true, None, 0.5, none()).await;
    let merge_src = claim(pool, a, g, false, Some(merged), 0.5, none()).await;
    let merge_at = edge(pool, (merged, "claim"), merge_src, "supersedes", None, None).await;
    // revision, with its act edge (who from the act edge, when from the
    // successor).
    let rev_pred = claim(pool, a, g, false, None, 0.5, none()).await;
    let rev_succ = claim(pool, a, g, true, Some(rev_pred), 0.5, none()).await;
    edge(
        pool,
        (rev_succ, "claim"),
        rev_pred,
        "supersedes",
        None,
        None,
    )
    .await;
    edge(
        pool,
        (act_agent, "agent"),
        rev_succ,
        "AUTHORED",
        Some(serde_json::json!({ "supersede_act": "supersede_claim" })),
        Some("epigraph.supersede_act_edge"),
    )
    .await;
    // revision, column only.
    let col_pred = claim(pool, a, g, false, None, 0.5, none()).await;
    let col_succ = claim(pool, a, g, true, Some(col_pred), 0.5, none()).await;
    // a fork: one reverted head (retired, its own lineage edge) and one
    // current successor.
    let fork_pred = claim(pool, a, g, false, None, 0.5, none()).await;
    let fork_reverted = claim(pool, a, g, false, Some(fork_pred), 0.5, none()).await;
    edge(
        pool,
        (fork_reverted, "claim"),
        fork_pred,
        "supersedes",
        None,
        None,
    )
    .await;
    let fork_current = claim(pool, a, g, true, Some(fork_pred), 0.5, none()).await;
    edge(
        pool,
        (fork_current, "claim"),
        fork_pred,
        "supersedes",
        None,
        None,
    )
    .await;
    // replaced: exactly one in-force edge; and one with two (a person's).
    let replaced = claim(pool, a, g, false, None, 0.5, none()).await;
    let replacer = claim(pool, a, g, true, None, 0.5, none()).await;
    let replaced_at = edge(
        pool,
        (replacer, "claim"),
        replaced,
        "supersedes",
        None,
        None,
    )
    .await;
    let replaced_twice = claim(pool, a, g, false, None, 0.5, none()).await;
    let r2 = claim(pool, a, g, true, None, 0.5, none()).await;
    edge(
        pool,
        (replacer, "claim"),
        replaced_twice,
        "supersedes",
        None,
        None,
    )
    .await;
    edge(
        pool,
        (r2, "claim"),
        replaced_twice,
        "SUPERSEDES",
        None,
        None,
    )
    .await;
    // deprecated, with a live operator withdrawal record.
    let deprecated = claim(pool, a, g, false, None, 0.05, none()).await;
    let withdrawn_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO claim_withdrawals (claim_id, run_id, retired_by, reason, ruling) \
         VALUES ($1, gen_random_uuid(), $2, 'fixture', 'fixture') RETURNING retired_at",
    )
    .bind(deprecated)
    .bind(operator)
    .fetch_one(pool)
    .await
    .expect("withdrawal record");
    // a pre-identity-edge dedup mark: a pointer and nothing else.
    let pointer_dedup = claim(pool, a, g, false, Some(canonical), 0.5, none()).await;
    // nothing to go on.
    let unknown = claim(pool, a, g, false, None, 0.5, none()).await;
    // a legacy mark that a successor ALSO names as a revision predecessor
    // (column and edge): typed identity, listed as AMBIGUOUS.
    let ambiguous = claim(
        pool,
        a,
        g,
        false,
        Some(canonical),
        0.5,
        legacy_props.clone(),
    )
    .await;
    let reviser = claim(pool, a, g, true, Some(ambiguous), 0.5, none()).await;
    edge(
        pool,
        (reviser, "claim"),
        ambiguous,
        "supersedes",
        None,
        None,
    )
    .await;
    // never selected: a CURRENT claim with a legacy dedup property, and a
    // retired row already typed.
    let current_legacy = claim(pool, a, g, true, None, 0.5, legacy_props).await;
    let already_typed = claim(pool, a, g, false, None, 0.5, none()).await;
    sqlx::query("UPDATE claims SET retired_kind = 'withdrawal' WHERE id = $1")
        .bind(already_typed)
        .execute(pool)
        .await
        .expect("type one row");
    Fx {
        marker,
        act_agent,
        operator,
        canonical,
        id_edge,
        id_edge_at,
        legacy,
        legacy_no_pointer,
        merged,
        merge_src,
        merge_at,
        rev_pred,
        rev_succ,
        col_pred,
        col_succ,
        fork_pred,
        fork_reverted,
        fork_current,
        replaced,
        replacer,
        replaced_at,
        replaced_twice,
        deprecated,
        withdrawn_at,
        pointer_dedup,
        unknown,
        current_legacy,
        already_typed,
        ambiguous,
    }
}

/// The dry run's census lines, exactly: the count per class, the HAND and
/// FORK lines, the excluded current rows, the total. It writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_prints_the_count_per_class_and_writes_nothing(pool: PgPool) {
    let fx = seed(&pool).await;
    let r = run_op(&pool, &["type-retirements"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    for line in [
        "CLASS\tdeprecated\t1",
        "CLASS\tidentity_edge\t1",
        "CLASS\tidentity_legacy\t3",
        "CLASS\tmerge\t1",
        "CLASS\tpointer_dedup\t1",
        "CLASS\treplaced_edge_only\t2",
        "CLASS\treverted_head\t1",
        "CLASS\trevision\t2",
        "CLASS\trevision_column_only\t1",
        "CLASS\tunknown\t1",
        "EXCLUDED\tcurrent_legacy_dedup\t1",
        "TOTAL\tto_type=12\thand=2\tforks=1\tlisted=2\tambiguous=1",
    ] {
        assert!(
            r.stdout.lines().any(|l| l == line),
            "missing {line:?}\n{}",
            r.show()
        );
    }
    assert_eq!(
        r.stdout
            .lines()
            .filter(|l| l.starts_with("CLASS\t"))
            .count(),
        10,
        "{}",
        r.show()
    );
    let hand: Vec<&str> = r
        .stdout
        .lines()
        .filter(|l| l.starts_with("HAND\t"))
        .collect();
    assert_eq!(hand.len(), 2, "{}", r.show());
    assert!(hand.iter().any(|l| l.starts_with(&format!(
        "HAND\t{}\tidentity_legacy\t",
        fx.legacy_no_pointer
    ))));
    assert!(hand.iter().any(|l| l.starts_with(&format!(
        "HAND\t{}\treplaced_edge_only\t",
        fx.replaced_twice
    ))));
    assert!(
        r.stdout.lines().any(|l| l
            == format!(
                "FORK\t{}\tsuccessors=2\tinto={}",
                fx.fork_pred, fx.fork_current
            )),
        "{}",
        r.show()
    );
    for line in [
        format!(
            "LIST\t{}\trevision_column_only\tinto={}",
            fx.col_pred, fx.col_succ
        ),
        format!("LIST\t{}\tunknown\tinto=-", fx.unknown),
        format!(
            "AMBIGUOUS\t{}\tidentity_legacy\talso a revision predecessor",
            fx.ambiguous
        ),
    ] {
        assert!(
            r.stdout.lines().any(|l| l == line),
            "missing {line:?}\n{}",
            r.show()
        );
    }
    for id in fx.selected() {
        assert_eq!(rec(&pool, id).await, UNTYPED, "the dry run wrote {id}");
    }
}

/// `--apply` types every selectable row as the class table says, from exact
/// sources only; HAND rows, the current legacy row and the typed row are
/// untouched; a second census plans nothing; the reversal restores exactly
/// what was there.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_types_each_class_and_the_reversal_clears_it(pool: PgPool) {
    let fx = seed(&pool).await;
    let manifest = scratch("manifest.jsonl");
    let r = run_op(
        &pool,
        &[
            "type-retirements",
            "--apply",
            "--confirm-count",
            "12",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "fixture",
            "--batch-size",
            "4",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("APPLIED: 12 row(s) typed"),
        "{}",
        r.show()
    );

    let rev_at = created_at(&pool, fx.rev_succ).await;
    let col_at = created_at(&pool, fx.col_succ).await;
    let expected = [
        (
            fx.id_edge,
            kind(
                "identity",
                Some(fx.canonical),
                Some(fx.id_edge_at),
                Some(fx.marker),
            ),
        ),
        (fx.legacy, kind("identity", Some(fx.canonical), None, None)),
        (
            fx.merge_src,
            kind("merge", Some(fx.merged), Some(fx.merge_at), None),
        ),
        (
            fx.rev_pred,
            kind(
                "revision",
                Some(fx.rev_succ),
                Some(rev_at),
                Some(fx.act_agent),
            ),
        ),
        (
            fx.col_pred,
            kind("revision", Some(fx.col_succ), Some(col_at), None),
        ),
        (
            fx.fork_pred,
            // A fork: the chosen successor is not the act that retired it,
            // so no time or actor.
            kind("revision", Some(fx.fork_current), None, None),
        ),
        (fx.fork_reverted, kind("withdrawal", None, None, None)),
        (
            fx.replaced,
            kind("replaced", Some(fx.replacer), Some(fx.replaced_at), None),
        ),
        (
            fx.deprecated,
            kind("withdrawal", None, Some(fx.withdrawn_at), Some(fx.operator)),
        ),
        (
            fx.pointer_dedup,
            kind("identity", Some(fx.canonical), None, None),
        ),
        (fx.unknown, kind("withdrawal", None, None, None)),
        (
            fx.ambiguous,
            kind("identity", Some(fx.canonical), None, None),
        ),
    ];
    for (id, want) in &expected {
        assert_eq!(&rec(&pool, *id).await, want, "claim {id}");
        assert_eq!(
            extra(&pool, *id).await,
            (None, None, Some("backfilled".to_string())),
            "claim {id}: typed afterwards, with no guess at why or for whom"
        );
    }
    assert_eq!(extra(&pool, fx.already_typed).await, (None, None, None));
    // A record typed by a build older than migration 489 says no provenance,
    // and its manifest still reverses it.
    let n = sqlx::query("UPDATE claims SET retired_provenance = NULL WHERE id = $1")
        .bind(fx.id_edge)
        .execute(&pool)
        .await
        .expect("an older run's row")
        .rows_affected();
    assert_eq!(n, 1);
    for id in [fx.legacy_no_pointer, fx.replaced_twice, fx.current_legacy] {
        assert_eq!(rec(&pool, id).await, UNTYPED, "{id} must be left alone");
    }
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(fx.current_legacy)
        .fetch_one(&pool)
        .await
        .expect("current legacy row");
    assert!(current, "a current claim is never retired");
    assert_eq!(
        rec(&pool, fx.already_typed).await,
        kind("withdrawal", None, None, None)
    );
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'operator.retirements_typed'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audit, 1, "one audit row per applied run");

    let again = run_op(&pool, &["type-retirements"]).await;
    assert!(
        again
            .stdout
            .lines()
            .any(|l| l == "TOTAL\tto_type=0\thand=2\tforks=0\tlisted=0\tambiguous=0"),
        "a second census plans nothing\n{}",
        again.show()
    );

    // The reversal: a dry run writes nothing, then the applied one clears
    // exactly the run's records. A row whose record changed since (here its
    // time, as a live act re-retiring it would) is kept.
    let moved: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE claims SET retired_at = now() - interval '1 minute' WHERE id = $1 \
         RETURNING retired_at",
    )
    .bind(fx.legacy)
    .fetch_one(&pool)
    .await
    .expect("move one record's time");
    // One whose record says an act wrote it is kept for that alone: its kind,
    // pointer, time and actor are still the run's.
    let n = sqlx::query("UPDATE claims SET retired_provenance = 'live' WHERE id = $1")
        .bind(fx.deprecated)
        .execute(&pool)
        .await
        .expect("a live record")
        .rows_affected();
    assert_eq!(n, 1);
    assert_eq!(rec(&pool, fx.deprecated).await, expected[8].1);
    let dry = run_op(
        &pool,
        &["reverse-retirement-types", "--manifest", p(&manifest)],
    )
    .await;
    assert_eq!(dry.code, 3, "{}", dry.show());
    assert!(dry.stdout.contains("cleared=10\tkept=2"), "{}", dry.show());
    assert_eq!(rec(&pool, fx.unknown).await, expected[10].1);
    let rev = run_op(
        &pool,
        &[
            "reverse-retirement-types",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
    )
    .await;
    assert_eq!(rev.code, 3, "{}", rev.show());
    assert!(
        rev.stdout.contains("REVERSED: cleared=10\tkept=2"),
        "{}",
        rev.show()
    );
    assert_eq!(rec(&pool, fx.deprecated).await, expected[8].1);
    assert_eq!(
        extra(&pool, fx.deprecated).await,
        (None, None, Some("live".to_string())),
        "a live record is kept"
    );
    for id in fx
        .selected()
        .into_iter()
        .filter(|id| ![fx.legacy, fx.deprecated].contains(id))
    {
        assert_eq!(
            rec(&pool, id).await,
            UNTYPED,
            "the reversal left {id} typed"
        );
        assert_eq!(extra(&pool, id).await, (None, None, None), "{id}");
    }
    assert_eq!(
        rec(&pool, fx.legacy).await,
        kind("identity", Some(fx.canonical), Some(moved), None),
        "a record that changed since the run is kept"
    );
    assert_eq!(
        rec(&pool, fx.already_typed).await,
        kind("withdrawal", None, None, None),
        "the reversal touches only its run's rows"
    );
}

/// A `--confirm-count` that is not the census's refuses with nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_confirm_count_writes_nothing(pool: PgPool) {
    let fx = seed(&pool).await;
    let manifest = scratch("manifest.jsonl");
    let r = run_op(
        &pool,
        &[
            "type-retirements",
            "--apply",
            "--confirm-count",
            "10",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "fixture",
        ],
    )
    .await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(r.stderr.contains("--confirm-count 10"), "{}", r.show());
    for id in fx.selected() {
        assert_eq!(rec(&pool, id).await, UNTYPED);
    }
}

/// A pointer-only duplicate that is itself retired is a duplicate, not its
/// canonical's revision successor: (a) a retired canonical (here deprecated)
/// keeps its own class, and (b) the middle of a pointer-only dedup chain is a
/// dedup mark into its canonical; both get a review line. A legacy dedup mark
/// with no `supersedes` that a later act revised is a revision, not a HAND
/// row.
#[sqlx::test(migrations = "../../migrations")]
async fn pointer_only_duplicates_and_revised_marks_are_classified_by_their_act(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "tr-shapes").await;
    let legacy_props = serde_json::json!({ "deduped_by": "fuzzy_dedup_claims" });

    // (a) a deprecated canonical C and its retired pointer-only duplicate D.
    let c = claim(&pool, a, g, false, None, 0.05, none()).await;
    let d = claim(&pool, a, g, false, Some(c), 0.5, none()).await;
    // (b) a pointer-only chain E -> D2 -> C2, C2 current.
    let c2 = claim(&pool, a, g, true, None, 0.5, none()).await;
    let d2 = claim(&pool, a, g, false, Some(c2), 0.5, none()).await;
    let e = claim(&pool, a, g, false, Some(d2), 0.5, none()).await;
    // a legacy dedup mark with no pointer, later revised by an edge-backed act.
    let x = claim(&pool, a, g, false, None, 0.5, legacy_props).await;
    let x2 = claim(&pool, a, g, true, Some(x), 0.5, none()).await;
    edge(&pool, (x2, "claim"), x, "supersedes", None, None).await;

    let r = run_op(&pool, &["type-retirements"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    let note = "a retired successor names it (read as a duplicate, not a revision)";
    for line in [
        "CLASS\tdeprecated\t1".to_string(),
        "CLASS\tpointer_dedup\t3".to_string(),
        "CLASS\trevision\t1".to_string(),
        format!("LIST\t{c}\tdeprecated\tinto=-\t{note}"),
        format!("LIST\t{d2}\tpointer_dedup\tinto={c2}\t{note}"),
        "TOTAL\tto_type=5\thand=0\tforks=0\tlisted=2\tambiguous=0".to_string(),
    ] {
        assert!(
            r.stdout.lines().any(|l| l == line),
            "missing {line:?}\n{}",
            r.show()
        );
    }

    let manifest = scratch("manifest.jsonl");
    let applied = run_op(
        &pool,
        &[
            "type-retirements",
            "--apply",
            "--confirm-count",
            "5",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "fixture",
        ],
    )
    .await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    let x2_at = created_at(&pool, x2).await;
    for (id, want) in [
        (c, kind("withdrawal", None, None, None)),
        (d, kind("identity", Some(c), None, None)),
        (d2, kind("identity", Some(c2), None, None)),
        (e, kind("identity", Some(d2), None, None)),
        (x, kind("revision", Some(x2), Some(x2_at), None)),
    ] {
        assert_eq!(rec(&pool, id).await, want, "claim {id}");
    }
}

/// A pointer that would show a private claim's id to a reader who cannot
/// see that claim (another group's private claim, or a private successor
/// named by a public row) is left for a person; a pointer at a public claim
/// is typed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pointer_outside_the_rows_audience_is_left_for_a_person(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "tr-scope").await;
    let (b, h) = fixture::seed_agent_with_group(&pool, "tr-other").await;
    // a private row marked a duplicate of another group's private claim.
    let t1 = claim(&pool, b, h, true, None, 0.5, none()).await;
    let p1 = claim(&pool, a, g, false, Some(t1), 0.5, none()).await;
    // a public claim revised by a private successor (the tenancy trigger
    // allows that direction; the reverse is refused at insert).
    let p2 = claim_vis(&pool, a, g, "public", false, None, 0.5, none()).await;
    let s2 = claim(&pool, a, g, true, Some(p2), 0.5, none()).await;
    edge(&pool, (s2, "claim"), p2, "supersedes", None, None).await;
    // a private row marked a duplicate of another group's PUBLIC claim.
    let t3 = claim_vis(&pool, b, h, "public", true, None, 0.5, none()).await;
    let p3 = claim(&pool, a, g, false, Some(t3), 0.5, none()).await;

    let r = run_op(&pool, &["type-retirements"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .lines()
            .any(|l| l == "TOTAL\tto_type=1\thand=2\tforks=0\tlisted=0\tambiguous=0"),
        "{}",
        r.show()
    );
    for (id, class) in [(p1, "pointer_dedup"), (p2, "revision")] {
        assert!(
            r.stdout
                .lines()
                .any(|l| l.starts_with(&format!("HAND\t{id}\t{class}\t"))),
            "{id} must be left for a person\n{}",
            r.show()
        );
    }

    let manifest = scratch("manifest.jsonl");
    let applied = run_op(
        &pool,
        &[
            "type-retirements",
            "--apply",
            "--confirm-count",
            "1",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "fixture",
        ],
    )
    .await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert_eq!(rec(&pool, p1).await, UNTYPED);
    assert_eq!(rec(&pool, p2).await, UNTYPED);
    assert_eq!(rec(&pool, p3).await, kind("identity", Some(t3), None, None));
}

/// The reversal clears only the rows of batches the manifest marks
/// committed: a batch whose lines were written but whose commit marker never
/// followed (a failed commit, or a crash after the fsync) is skipped and
/// counted, never cleared, so a later run's identical record survives.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_skips_a_batch_with_no_commit_marker(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "tr-reverse").await;
    let u1 = claim(&pool, a, g, false, None, 0.5, none()).await;
    let u2 = claim(&pool, a, g, false, None, 0.5, none()).await;
    for id in [u1, u2] {
        sqlx::query("UPDATE claims SET retired_kind = 'withdrawal' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("type a row");
    }
    let row = |batch: u32, id: Uuid| {
        serde_json::json!({
            "batch": batch, "claim_id": id, "class": "unknown", "kind": "withdrawal",
            "into": null, "at": null, "by": null, "prior_at": null, "prior_by": null,
        })
        .to_string()
    };
    let manifest = scratch("manifest.jsonl");
    std::fs::write(
        &manifest,
        [
            serde_json::json!({ "manifest": "type-retirements", "version": 1 }).to_string(),
            row(1, u1),
            serde_json::json!({ "committed_batch": 1 }).to_string(),
            row(2, u2),
        ]
        .join("\n")
            + "\n",
    )
    .expect("write manifest");
    let rev = run_op(
        &pool,
        &[
            "reverse-retirement-types",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
    )
    .await;
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert!(
        rev.stdout
            .contains("REVERSED: cleared=1\tkept=0\tunconfirmed=1"),
        "{}",
        rev.show()
    );
    assert_eq!(rec(&pool, u1).await, UNTYPED);
    assert_eq!(
        rec(&pool, u2).await,
        kind("withdrawal", None, None, None),
        "a row of an unconfirmed batch is never cleared"
    );
}
