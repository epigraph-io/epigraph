//! `epigraph-operator retire-repeated-edges` and `reverse-repeated-edges`
//! (backlog 54ae8f50), driven through the real binary on the maintenance DSN
//! against a `#[sqlx::test]` database migrated 001 -> head.
//!
//! The fixture holds, for each relationship the verb takes, a true repeat and
//! a row that shares its source, target and relationship but says something
//! else. Only the first kind may be retired.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use epigraph_cli::operator::repeated_edges as re;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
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
    let d = std::env::temp_dir().join(format!("operator-repeated-edges-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

type End = (Uuid, &'static str);

/// An edge as its writer files it: both reserved ingest records declared.
async fn edge(pool: &PgPool, src: End, tgt: End, rel: &str, props: Value) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    for setting in [
        epigraph_db::INGEST_RECORD_SETTING,
        "epigraph.ingest_written_edge",
    ] {
        sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
            .bind(setting)
            .execute(&mut *tx)
            .await
            .expect("declare the writer");
    }
    let id = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(rel)
    .bind(props)
    .fetch_one(&mut *tx)
    .await
    .unwrap_or_else(|e| panic!("{rel} edge: {e}"));
    tx.commit().await.expect("commit");
    id
}

async fn paper(pool: &PgPool, key: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, $1, 'public', '00000000-0000-0000-0000-000000000000') RETURNING id",
    )
    .bind(key)
    .fetch_one(pool)
    .await
    .expect("paper")
}

/// A live BBA keyed on `edge`.
async fn bba(pool: &PgPool, claim: Uuid, agent: Uuid, edge: Uuid) {
    let viewer = fixture::public_viewer(pool).await;
    let frame = {
        let mut conn = pool.acquire().await.unwrap();
        epigraph_engine::edge_factor::ensure_binary_frame(&mut conn, &viewer)
            .await
            .expect("binary_truth frame")
    };
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses, combination_method, source_strength, evidence_type, \
                                     locality_tag) \
         VALUES ($1, $2, $3, 'edge', $4, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 'edge_factor', 0.8, \
                 'derived_support', 'cross')",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(edge)
    .execute(pool)
    .await
    .expect("edge BBA");
}

/// Every row of `table`, whole, by id.
async fn rows(pool: &PgPool, table: &str) -> Vec<Value> {
    sqlx::query_scalar(&format!("SELECT to_jsonb(t) FROM {table} t ORDER BY id"))
        .fetch_all(pool)
        .await
        .expect("rows")
}

async fn retired(pool: &PgPool) -> BTreeSet<Uuid> {
    sqlx::query_scalar("SELECT id FROM edges WHERE valid_to IS NOT NULL")
        .fetch_all(pool)
        .await
        .expect("retired edges")
        .into_iter()
        .collect()
}

async fn audits(pool: &PgPool, event: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = $1 \
          ORDER BY (details->>'batch')::int",
    )
    .bind(event)
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

/// The permission bits of a file the run wrote.
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("output file")
        .permissions()
        .mode()
        & 0o777
}

fn read_ids(path: &Path) -> BTreeSet<Uuid> {
    std::fs::read_to_string(path)
        .expect("list")
        .lines()
        .map(|l| l.parse().expect("edge id"))
        .collect()
}

const ALL: [&str; 18] = [
    "--relationship",
    "authored",
    "--relationship",
    "AUTHORED",
    "--relationship",
    "asserts",
    "--relationship",
    "ingested_claim",
    "--relationship",
    "processed_by",
    "--relationship",
    "cites",
    "--relationship",
    "qualifies",
    "--relationship",
    "supports",
    "--relationship",
    "decomposes_to",
];

async fn retire(pool: &PgPool, rest: &[&str]) -> Run {
    let mut args = vec!["retire-repeated-edges"];
    args.extend(ALL);
    args.extend(rest);
    run_op(pool, &args).await
}

/// `(repeat, kept)` pairs, `(row left, reason)`, and the held repeat.
struct Fx {
    repeats: Vec<(Uuid, Uuid)>,
    left: Vec<(Uuid, &'static str)>,
    held: Uuid,
    /// The `supports` pair, whose factor is keyed on the repeat.
    coupled: (Uuid, Uuid),
}

async fn seed(pool: &PgPool) -> Fx {
    let (agent, group) = fixture::seed_agent_with_group(pool, "repeated-edges").await;
    let (p1, _) = fixture::seed_agent_with_group(pool, "ingest-one").await;
    let (p2, _) = fixture::seed_agent_with_group(pool, "ingest-two").await;
    let doc = (paper(pool, "10.9999/repeated.1").await, "paper");
    let who = (agent, "agent");
    let mut c = Vec::new();
    for i in 0..6 {
        let id = fixture::seed_public_claim(pool, agent, &format!("repeat claim {i}")).await;
        c.push((id, "claim"));
    }
    let (mut repeats, mut left) = (Vec::new(), Vec::new());

    // authored: a row without a position says something other than one with it.
    let keep = edge(pool, who, doc, "authored", json!({"position": 0})).await;
    repeats.push((
        edge(pool, who, doc, "authored", json!({"position": 0})).await,
        keep,
    ));
    for props in [json!({"position": 1}), json!({})] {
        left.push((
            edge(pool, who, doc, "authored", props).await,
            "other properties (position)",
        ));
    }

    // AUTHORED: the creation and a later re-assertion; `authored` on the same
    // pair is another relationship. The row that says most is the group's
    // first, so the bare fact is the one listed beside it.
    let keep = edge(pool, who, c[0], "AUTHORED", json!({})).await;
    repeats.push((edge(pool, who, c[0], "AUTHORED", json!({})).await, keep));
    edge(pool, who, c[0], "AUTHORED", json!({"was_created": false})).await;
    left.push((keep, "other properties (was_created)"));
    edge(pool, who, c[0], "authored", json!({})).await;

    // asserts: one marked row per ingest principal.
    let marked = |by: Uuid| json!({"ingest_written": {"by": by, "tool": "ingest_document"}});
    let keep = edge(pool, doc, c[0], "asserts", marked(p1)).await;
    repeats.push((edge(pool, doc, c[0], "asserts", marked(p1)).await, keep));
    left.push((
        edge(pool, doc, c[0], "asserts", marked(p2)).await,
        "another ingest's row (one per ingest principal)",
    ));

    let record = |created: bool| json!({"created_claim": created});
    let keep = edge(pool, doc, c[0], "ingested_claim", record(true)).await;
    repeats.push((
        edge(pool, doc, c[0], "ingested_claim", record(true)).await,
        keep,
    ));
    left.push((
        edge(pool, doc, c[0], "ingested_claim", record(false)).await,
        "other properties (created_claim)",
    ));

    // processed_by: the pipeline is the fact.
    let stamp = |p: &str, at: &str| json!({"pipeline": p, "at": at});
    let keep = edge(pool, doc, who, "processed_by", stamp("v1:ch1", "mon")).await;
    repeats.push((
        edge(pool, doc, who, "processed_by", stamp("v1:ch1", "tue")).await,
        keep,
    ));
    left.push((
        edge(pool, doc, who, "processed_by", stamp("v1:ch2", "mon")).await,
        "other properties (pipeline)",
    ));

    // Links: the row that says more is kept, though it is newer.
    let bare = edge(pool, c[0], c[1], "cites", json!({})).await;
    let keep = edge(pool, c[0], c[1], "cites", json!({"why": "x"})).await;
    repeats.push((bare, keep));
    left.push((
        edge(pool, c[0], c[1], "cites", json!({"why": "y"})).await,
        "other properties (why)",
    ));

    let bare = edge(pool, c[2], c[3], "SUPPORTS", json!({})).await;
    let keep = edge(pool, c[2], c[3], "supports", json!({"why": "x"})).await;
    repeats.push((bare, keep));

    let keep = edge(pool, c[3], c[4], "decomposes_to", json!({})).await;
    repeats.push((
        edge(pool, c[3], c[4], "decomposes_to", json!({})).await,
        keep,
    ));
    // Private to a group: its readers and the public row's differ.
    let private: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to', 'group', $3) RETURNING id",
    )
    .bind(c[3].0)
    .bind(c[4].0)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("private edge");
    left.push((private, "another owner or other readers"));

    // Two rows keying a live BBA each, and a third that keys none.
    let plain = edge(pool, c[4], c[5], "qualifies", json!({})).await;
    let keep = edge(pool, c[4], c[5], "qualifies", json!({})).await;
    let held = edge(pool, c[4], c[5], "qualifies", json!({})).await;
    bba(pool, c[5].0, agent, keep).await;
    bba(pool, c[5].0, agent, held).await;
    repeats.push((plain, keep));

    // Rows of one: untouched.
    edge(pool, c[1], c[0], "cites", json!({})).await;
    edge(pool, c[1], c[0], "supports", json!({})).await;
    Fx {
        repeats,
        left,
        held,
        coupled: (c[2].0, c[3].0),
    }
}

/// The one factor over the pair: the edge it is keyed on.
async fn factor_edge(pool: &PgPool, (a, b): (Uuid, Uuid)) -> String {
    sqlx::query_scalar(
        "SELECT properties->>'source_edge_id' FROM factors \
          WHERE variable_ids = ARRAY[LEAST($1, $2), GREATEST($1, $2)]::uuid[]",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("the pair's one factor")
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_true_repeats_are_retired_and_the_reversal_is_exact(pool: PgPool) {
    let fx = seed(&pool).await;
    let want: BTreeSet<Uuid> = fx.repeats.iter().map(|r| r.0).collect();
    let n = want.len();
    let (edges, factors) = (rows(&pool, "edges").await, rows(&pool, "factors").await);
    let masses = rows(&pool, "mass_functions").await;

    // Dry run: the list, every reason, nothing written.
    let list = scratch("list");
    let dry = retire(&pool, &["--list-out", p(&list)]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(read_ids(&list), want, "{}", dry.show());
    for (row, kept) in &fx.repeats {
        assert!(
            dry.stdout.contains(&format!("retire {row} keep {kept}: ")),
            "{row} {kept}\n{}",
            dry.show()
        );
    }
    for (row, why) in &fx.left {
        assert!(
            dry.stdout
                .lines()
                .any(|l| l.starts_with(&format!("left in force {row} ")) && l.ends_with(why)),
            "{row}: {why}\n{}",
            dry.show()
        );
    }
    assert!(
        dry.stdout.contains(&format!("HELD {} ", fx.held))
            && dry.stdout.contains(&format!("to_retire: {n} edge(s)")),
        "{}",
        dry.show()
    );

    // Refused: a wrong count, and a list naming an edge that is no repeat.
    let manifest = scratch("manifest.jsonl");
    let count = n.to_string();
    let foreign = scratch("foreign");
    std::fs::write(&foreign, format!("{}\n", fx.left[0].0)).unwrap();
    for (file, confirm, says) in [
        (&list, "1", "--confirm-count is not the"),
        (&foreign, "1", "are no repeat to retire now"),
    ] {
        let r = retire(
            &pool,
            &[
                "--apply",
                "--list",
                p(file),
                "--confirm-count",
                confirm,
                "--manifest-out",
                p(&manifest),
                "--reason",
                "test",
            ],
        )
        .await;
        assert!(r.code == 1 && r.stderr.contains(says), "{}", r.show());
    }
    assert!(!manifest.exists(), "a refused run writes no manifest");
    assert_eq!(rows(&pool, "edges").await, edges, "nothing was written");
    assert_eq!(
        factor_edge(&pool, fx.coupled).await,
        fx.repeats
            .iter()
            .find(|r| edges
                .iter()
                .any(|e| e["id"] == json!(r.0) && e["relationship"] == "SUPPORTS"))
            .unwrap()
            .0
            .to_string(),
        "PREMISE: the factor is keyed on the repeat"
    );

    let apply = retire(
        &pool,
        &[
            "--apply",
            "--list",
            p(&list),
            "--confirm-count",
            &count,
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
            "--batch-size",
            "4",
        ],
    )
    .await;
    assert!(
        apply.code == 0
            && apply
                .stdout
                .contains("factors re-keyed to an edge in force: 1; left"),
        "{}",
        apply.show()
    );
    let claims = PathBuf::from(format!("{}.claims", manifest.display()));
    for file in [&list, &manifest, &claims] {
        assert_eq!(mode(file), 0o600, "{} is owner-only", file.display());
    }
    assert_eq!(retired(&pool).await, want, "exactly the repeats");
    assert_eq!(
        rows(&pool, "edges").await.len(),
        edges.len(),
        "none deleted"
    );
    assert_eq!(
        rows(&pool, "mass_functions").await,
        masses,
        "no BBA touched"
    );
    let (repeat, kept) = *fx
        .repeats
        .iter()
        .find(|r| {
            edges
                .iter()
                .any(|e| e["id"] == json!(r.0) && e["relationship"] == "SUPPORTS")
        })
        .unwrap();
    assert_ne!(repeat, kept);
    assert_eq!(factor_edge(&pool, fx.coupled).await, kept.to_string());
    let a = audits(&pool, re::EVENT_APPLY).await;
    assert_eq!(a.len(), n.div_ceil(4), "one audit row per batch: {a:?}");
    assert_eq!(
        a.iter()
            .map(|d| d["retired"].as_u64().unwrap())
            .sum::<u64>(),
        n as u64
    );
    assert!(a.iter().all(|d| d["reason"] == "test"));

    let again = retire(&pool, &[]).await;
    assert!(
        again.code == 0 && again.stdout.contains("to_retire: 0 edge(s)"),
        "{}",
        again.show()
    );

    // The reversal: a dry run writes nothing, then every row is as it was.
    let after = rows(&pool, "edges").await;
    let rev = ["reverse-repeated-edges", "--manifest", p(&manifest)];
    let r = run_op(&pool, &rev).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(rows(&pool, "edges").await, after);
    let r = run_op(&pool, &[&rev[..], &["--apply"]].concat()).await;
    assert!(
        r.code == 0
            && r.stdout
                .contains(&format!("{n} recorded edge(s); {n} restored")),
        "{}",
        r.show()
    );
    assert_eq!(rows(&pool, "edges").await, edges);
    assert_eq!(rows(&pool, "factors").await, factors);
    let a = audits(&pool, re::EVENT_REVERSE).await;
    assert_eq!(
        a.iter()
            .map(|d| d["restored"].as_u64().unwrap())
            .sum::<u64>(),
        n as u64,
        "{a:?}"
    );
    let r = run_op(&pool, &[&rev[..], &["--apply"]].concat()).await;
    assert_eq!(r.code, 3, "nothing left to restore\n{}", r.show());
    assert_eq!(rows(&pool, "edges").await, edges);
}

/// The held repeat goes once its BBA is withdrawn.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_repeat_is_retired_once_its_bba_is_withdrawn(pool: PgPool) {
    let fx = seed(&pool).await;
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = source_agent_id, \
                retract_reason = 'counted twice' WHERE slot_id = $1",
    )
    .bind(fx.held)
    .execute(&pool)
    .await
    .expect("withdraw the BBA");
    let list = scratch("list");
    let dry = retire(&pool, &["--list-out", p(&list)]).await;
    assert!(
        read_ids(&list).contains(&fx.held) && !dry.stdout.contains("HELD"),
        "{}",
        dry.show()
    );
}

/// Between the census and the batch's lock, one kept row is retired and one
/// repeat gains a property. Neither repeat is retired (the first would take
/// the fact with it), the third is, and the run says so (exit 3). An edge
/// taken off the list stays in force.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_changed_since_the_census_is_left_alone(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "repeated-stale").await;
    let mut pairs = Vec::new();
    for i in 0..4 {
        let a = fixture::seed_public_claim(&pool, agent, &format!("stale a{i}")).await;
        let b = fixture::seed_public_claim(&pool, agent, &format!("stale b{i}")).await;
        let (a, b) = ((a, "claim"), (b, "claim"));
        let keep = edge(&pool, a, b, "cites", json!({})).await;
        pairs.push((keep, edge(&pool, a, b, "cites", json!({})).await));
    }
    let list = scratch("list");
    let ids: Vec<String> = pairs[..3].iter().map(|r| r.1.to_string()).collect();
    std::fs::write(&list, format!("# reviewed\n{}\n", ids.join("\n"))).unwrap();
    let o = re::Options {
        relationships: vec!["cites".into()],
        list_out: None,
        list: Some(list),
        apply: true,
        confirm_count: Some(3),
        manifest_out: Some(scratch("manifest.jsonl")),
        reason: "test".into(),
        batch_size: 10,
        lock_timeout: "30s".into(),
        statement_timeout: "1min".into(),
    };
    re::validate(&o).expect("options");

    let mut gate = pool.begin().await.unwrap();
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(pairs[0].0)
        .execute(&mut *gate)
        .await
        .unwrap();
    sqlx::query("UPDATE edges SET properties = '{\"why\": \"z\"}' WHERE id = $1")
        .bind(pairs[1].1)
        .execute(&mut *gate)
        .await
        .unwrap();
    let p2 = pool.clone();
    let task = tokio::spawn(async move {
        let mut conn = p2.acquire().await.unwrap();
        re::run(&mut conn, &o, "test", &mut Vec::new()).await
    });
    let mut waiting = false;
    for _ in 0..400 {
        assert!(!task.is_finished(), "the batch waits for the row locks");
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
             AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if n > 0 {
            waiting = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(waiting);
    gate.commit().await.unwrap();
    let r = task.await.unwrap().expect("run");
    assert_eq!(
        (r.retired, r.changed_since_census, r.exit_code()),
        (1, 2, 3),
        "{r:?}"
    );
    assert_eq!(
        retired(&pool).await,
        BTreeSet::from([pairs[0].0, pairs[2].1]),
        "the gate's own retirement and the third repeat"
    );
}

/// Five `cites` pairs, their repeats retired by one applied run; the manifest.
async fn applied(pool: &PgPool, agent: Uuid) -> (Vec<(Uuid, Uuid)>, Vec<[Uuid; 2]>, PathBuf) {
    let (mut pairs, mut claims) = (Vec::new(), Vec::new());
    for i in 0..5 {
        let a = fixture::seed_public_claim(pool, agent, &format!("undo a{i}")).await;
        let b = fixture::seed_public_claim(pool, agent, &format!("undo b{i}")).await;
        let (s, t) = ((a, "claim"), (b, "claim"));
        let keep = edge(pool, s, t, "cites", json!({})).await;
        pairs.push((keep, edge(pool, s, t, "cites", json!({})).await));
        claims.push([a, b]);
    }
    let (list, manifest) = (scratch("list"), scratch("manifest.jsonl"));
    let dry = retire(pool, &["--list-out", p(&list)]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    let run = retire(
        pool,
        &[
            "--apply",
            "--list",
            p(&list),
            "--confirm-count",
            "5",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(
        retired(pool).await,
        pairs.iter().map(|r| r.1).collect::<BTreeSet<_>>()
    );
    (pairs, claims, manifest)
}

/// What changed between the apply and the reversal decides each repeat: one
/// whose kept edge was withdrawn or deleted is held, one whose endpoint
/// changed is held, one on a claim since replaced is restored and listed, and
/// an unchanged one is restored without a word.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_holds_a_withdrawn_fact_and_lists_a_replaced_claim(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "repeated-undo").await;
    let (pairs, claims, manifest) = applied(&pool, agent).await;
    let [withdrawn, deleted, moved, replaced, plain] = pairs[..] else {
        panic!("five pairs")
    };
    let exec = |sql: &'static str, a: Uuid, b: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query(sql)
                .bind(a)
                .bind(b)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
        }
    };
    exec(
        "UPDATE edges SET valid_to = now() WHERE id = $1 AND id <> $2",
        withdrawn.0,
        Uuid::nil(),
    )
    .await;
    exec(
        "DELETE FROM edges WHERE id = $1 AND id <> $2",
        deleted.0,
        Uuid::nil(),
    )
    .await;
    exec(
        "UPDATE edges SET target_id = $2 WHERE id = $1",
        moved.1,
        claims[4][1],
    )
    .await;
    // What a supersession's cascade leaves: the kept edge on the replacement.
    let next = fixture::seed_public_claim(&pool, agent, "undo replacement").await;
    exec(
        "UPDATE claims SET is_current = false, supersedes = NULL WHERE id = $1 AND id <> $2",
        claims[3][0],
        next,
    )
    .await;
    exec(
        "UPDATE edges SET source_id = $2 WHERE id = $1",
        replaced.0,
        next,
    )
    .await;
    let stamps = rows(&pool, "edges").await;

    let args = [
        "reverse-repeated-edges",
        "--manifest",
        p(&manifest),
        "--apply",
    ];
    let r = run_op(&pool, &args).await;
    assert_eq!(r.code, 3, "{}", r.show());
    for (repeat, kept) in [(withdrawn.1, withdrawn.0), (deleted.1, deleted.0)] {
        assert!(
            r.stdout.contains(&format!(
                "HELD {repeat}: its kept edge {kept} was withdrawn or deleted"
            )),
            "{}",
            r.show()
        );
    }
    let listed = format!(
        "restored {} on a claim that is no longer current ({}); its kept edge {} is now {next} -> {}",
        replaced.1, claims[3][0], replaced.0, claims[3][1]
    );
    assert!(
        r.stdout.contains(&listed)
            && r.stdout.matches("no longer current (").count() == 1
            && r.stdout.contains("5 recorded edge(s); 2 restored")
            && r.stdout.contains("1 gone or changed endpoints"),
        "{}",
        r.show()
    );
    assert_eq!(
        retired(&pool).await,
        BTreeSet::from([withdrawn.0, withdrawn.1, deleted.1, moved.1]),
        "the plain and the replaced repeat are back"
    );
    let after = rows(&pool, "edges").await;
    for (b, a) in stamps.iter().zip(&after) {
        let back = [replaced.1, plain.1].iter().any(|id| b["id"] == json!(id));
        assert_eq!(b != a, back, "{b}");
    }
}

/// A sealed row's columns do not show what it says: it repeats no row and no
/// row repeats it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_link_is_left_in_force(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "repeated-sealed").await;
    let a = fixture::seed_public_claim(&pool, agent, "sealed a").await;
    let b = fixture::seed_public_claim(&pool, agent, "sealed b").await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        ids.push(edge(&pool, (a, "claim"), (b, "claim"), "cites", json!({})).await);
    }
    let dry = retire(&pool, &[]).await;
    assert!(
        dry.stdout.contains("to_retire: 1 edge(s)"),
        "PREMISE\n{}",
        dry.show()
    );
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&pool)
    .await
    .expect("key epoch");
    sqlx::query(
        "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier, encrypted_labels) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
    )
    .bind(ids[1])
    .bind(group)
    .execute(&pool)
    .await
    .expect("seal");
    let dry = retire(&pool, &[]).await;
    assert!(
        dry.code == 0
            && dry.stdout.contains("to_retire: 0 edge(s)")
            && dry.stdout.contains("a sealed row (edge_encryption)"),
        "{}",
        dry.show()
    );
}
