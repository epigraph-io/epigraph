//! `epigraph-operator legacy-dedup-residue` and
//! `reverse-legacy-dedup-residue` (backlog cfc7ee0a), driven through the real
//! binary on the maintenance DSN against a `#[sqlx::test]` database migrated
//! 001 -> head.
//!
//! # The fixture
//!
//! Every population row carries `deduped_by = fuzzy_dedup_claims`, is current,
//! supersedes nothing and is no retired claim's canonical:
//!
//! * `p1` -> `p1_target`: a current claim with the same text (P1);
//! * `chain_a` -> `chain_b` -> `chain_c`: two P1 rows in a chain, both
//!   converted into `chain_c`;
//! * `cross` -> `cross_target`: same text, but the target is a GROUP claim
//!   (P1, held cross_group);
//! * `p2` (other text), `p3` (a retired target), `p4` (no such claim), `p5`
//!   (itself), `p6` (no `deduped_into`): the five rows a strip acts on.
//!
//! And two rows outside the population: `canonical` (a retired claim
//! supersedes it) and `retired` (not current).

mod viewer_fixture;

use epigraph_core::ClaimId;
use epigraph_db::ClaimRepository;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeMap;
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

    fn line(&self, prefix: &str) -> String {
        self.stdout
            .lines()
            .find(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("no line {prefix:?}:\n{}", self.show()))
            .to_string()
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
    let d = std::env::temp_dir().join(format!("operator-ldr-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[allow(dead_code)]
struct Fx {
    agent: Uuid,
    p1: Uuid,
    p1_target: Uuid,
    chain_a: Uuid,
    chain_b: Uuid,
    chain_c: Uuid,
    cross: Uuid,
    cross_target: Uuid,
    p2: Uuid,
    p3: Uuid,
    p4: Uuid,
    p5: Uuid,
    p6: Uuid,
    canonical: Uuid,
    retired: Uuid,
}

impl Fx {
    fn strip_rows(&self) -> [Uuid; 5] {
        [self.p2, self.p3, self.p4, self.p5, self.p6]
    }
}

/// Give `claim` the legacy residue: `deduped_by`, `deduped_at`, optionally
/// `deduped_into`, plus a property and labels that are not residue.
async fn mark_legacy(pool: &PgPool, claim: Uuid, into: Option<String>) {
    let mut props = json!({
        "deduped_by": "fuzzy_dedup_claims",
        "deduped_at": "2026-03-01 12:00:00.123456+00",
        "keep": {"n": 1},
    });
    if let Some(into) = into {
        props["deduped_into"] = Value::String(into);
    }
    sqlx::query("UPDATE claims SET properties = $2, labels = $3 WHERE id = $1")
        .bind(claim)
        .bind(&props)
        .bind(vec!["alpha".to_string(), "deduped".into(), "omega".into()])
        .execute(pool)
        .await
        .expect("legacy residue");
}

async fn retire(pool: &PgPool, claim: Uuid, supersedes: Option<Uuid>) {
    sqlx::query("UPDATE claims SET is_current = false, supersedes = $2 WHERE id = $1")
        .bind(claim)
        .bind(supersedes)
        .execute(pool)
        .await
        .expect("retire");
}

async fn seed(pool: &PgPool) -> Fx {
    let (agent, group) = fixture::seed_agent_with_group(pool, "legacy-dedup-residue").await;
    let pubc = |c: &'static str| fixture::seed_public_claim(pool, agent, c);
    let p1 = pubc("alpha text").await;
    let p1_target = pubc("alpha text").await;
    let chain_a = pubc("chain text").await;
    let chain_b = pubc("chain text").await;
    let chain_c = pubc("chain text").await;
    let cross = pubc("cross text").await;
    let cross_target = fixture::seed_group_claim(pool, agent, group, "cross text").await;
    let p2 = pubc("p2 text").await;
    let p2_target = pubc("other text").await;
    let p3 = pubc("p3 text").await;
    let p3_target = pubc("p3 text").await;
    retire(pool, p3_target, None).await;
    let p4 = pubc("p4 text").await;
    let p5 = pubc("p5 text").await;
    let p6 = pubc("p6 text").await;
    let canonical = pubc("canonical text").await;
    let canon_dup = pubc("canonical text").await;
    retire(pool, canon_dup, Some(canonical)).await;
    let retired = pubc("retired text").await;

    mark_legacy(pool, p1, Some(p1_target.to_string())).await;
    mark_legacy(pool, chain_a, Some(chain_b.to_string())).await;
    mark_legacy(pool, chain_b, Some(chain_c.to_string())).await;
    mark_legacy(pool, cross, Some(cross_target.to_string())).await;
    mark_legacy(pool, p2, Some(p2_target.to_string())).await;
    mark_legacy(pool, p3, Some(p3_target.to_string())).await;
    mark_legacy(pool, p4, Some(Uuid::new_v4().to_string())).await;
    mark_legacy(pool, p5, Some(p5.to_string().to_uppercase())).await;
    mark_legacy(pool, p6, None).await;
    mark_legacy(pool, canonical, Some(Uuid::new_v4().to_string())).await;
    mark_legacy(pool, retired, None).await;
    retire(pool, retired, None).await;
    Fx {
        agent,
        p1,
        p1_target,
        chain_a,
        chain_b,
        chain_c,
        cross,
        cross_target,
        p2,
        p3,
        p4,
        p5,
        p6,
        canonical,
        retired,
    }
}

/// One claim's `(labels, properties, is_current, supersedes)`.
type ClaimState = (Option<Vec<String>>, Value, bool, Option<Uuid>);

/// Every claim's [`ClaimState`].
async fn snapshot(pool: &PgPool) -> BTreeMap<Uuid, ClaimState> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(Uuid, Option<Vec<String>>, Value, Option<bool>, Option<Uuid>)> =
        sqlx::query_as("SELECT id, labels, properties, is_current, supersedes FROM claims")
            .fetch_all(pool)
            .await
            .expect("snapshot");
    rows.into_iter()
        .map(|(id, l, pr, c, s)| (id, (l, pr, c.unwrap_or(true), s)))
        .collect()
}

async fn events(pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .expect("events")
}

/// The dry run classifies every class, plans the chain into its end, holds
/// the cross-group pair, leaves the canonical and the retired row out, and
/// writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_classifies_and_writes_nothing(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = snapshot(&pool).await;
    let r = run_op(&pool, &["legacy-dedup-residue", "--sample-p1", "10"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.line("POPULATION:")
            .starts_with("POPULATION: 9 current claim(s) carry deduped_by"),
        "{}",
        r.show()
    );
    assert_eq!(
        r.line("CLASS P1_into_current_same_hash"),
        "CLASS P1_into_current_same_hash: 4; held: cross_group 1; to convert 3 (via_chain 1)"
    );
    for (class, n) in [
        ("P2_into_current_other_hash", 1),
        ("P3_into_retired", 1),
        ("P4_into_missing", 1),
        ("P5_into_self", 1),
        ("P6_no_into", 1),
    ] {
        assert_eq!(
            r.line(&format!("CLASS {class}")),
            format!("CLASS {class}: {n}; held: none; to strip {n}"),
            "{}",
            r.show()
        );
    }
    assert_eq!(r.line("STRIP (P2..P6)"), "STRIP (P2..P6): to_strip 5");
    // The chain's both rows go to its END; the cross-group pair is not listed.
    for (dup, survivor) in [
        (fx.p1, fx.p1_target),
        (fx.chain_a, fx.chain_c),
        (fx.chain_b, fx.chain_c),
    ] {
        let want = format!("SAMPLE P1 pair: {dup} -> {survivor}");
        assert!(r.stdout.lines().any(|l| l == want), "{want}\n{}", r.show());
    }
    assert!(!r.stdout.contains(&fx.cross.to_string()), "{}", r.show());
    assert!(
        !r.stdout.contains(&fx.canonical.to_string()),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("DRY RUN"), "{}", r.show());
    assert_eq!(snapshot(&pool).await, before, "a dry run wrote");
    assert_eq!(events(&pool, "claim.legacy_dedup_stripped").await, 0);
}

/// The strip removes exactly the residue from P2..P6 (one audit row per
/// batch, the removed values in the manifest), a second dry run finds nothing
/// to strip, and the reversal puts back every row byte for byte, holding a
/// row changed since.
#[sqlx::test(migrations = "../../migrations")]
async fn the_strip_is_exact_idempotent_and_reversible(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = snapshot(&pool).await;
    let manifest = scratch("strip.jsonl");

    // A wrong count is refused with nothing written.
    let r = run_op(
        &pool,
        &[
            "legacy-dedup-residue",
            "--apply",
            "--confirm-count",
            "4",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test strip",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert_eq!(snapshot(&pool).await, before);

    let manifest = scratch("strip2.jsonl");
    let r = run_op(
        &pool,
        &[
            "legacy-dedup-residue",
            "--apply",
            "--confirm-count",
            "5",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test strip",
            "--batch-size",
            "3",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains("APPLIED: stripped 5 claim(s) in 2 committed batch(es)"),
        "{}",
        r.show()
    );
    assert_eq!(events(&pool, "claim.legacy_dedup_stripped").await, 2);
    let after = snapshot(&pool).await;
    for (id, (labels, props, current, supersedes)) in &after {
        let (b_labels, b_props, b_current, b_supersedes) = &before[id];
        assert_eq!((current, supersedes), (b_current, b_supersedes), "{id}");
        if fx.strip_rows().contains(id) {
            assert_eq!(
                labels.as_deref(),
                Some(&["alpha".to_string(), "omega".to_string()][..]),
                "{id}"
            );
            assert_eq!(props, &json!({"keep": {"n": 1}}), "{id}");
        } else {
            assert_eq!(
                (labels, props),
                (b_labels, b_props),
                "{id} is not a strip row"
            );
        }
    }
    let lines: Vec<Value> = std::fs::read_to_string(&manifest)
        .expect("manifest")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json line"))
        .collect();
    let p3_line = lines
        .iter()
        .find(|l| l["claim_id"] == fx.p3.to_string())
        .expect("p3 line");
    assert_eq!(p3_line["class"], "P3_into_retired");
    assert_eq!(p3_line["labels"], json!(["deduped"]));
    assert_eq!(
        p3_line["labels_before"],
        json!(["alpha", "deduped", "omega"])
    );
    assert_eq!(p3_line["properties"]["deduped_by"], "fuzzy_dedup_claims");

    // Idempotent: nothing left to strip.
    let r = run_op(&pool, &["legacy-dedup-residue"]).await;
    assert_eq!(
        r.line("STRIP (P2..P6)"),
        "STRIP (P2..P6): to_strip 0",
        "{}",
        r.show()
    );

    // A manifest line naming a key a strip never removes (hand-edited or
    // corrupt) refuses the whole reversal: nothing is restored.
    let stripped = snapshot(&pool).await;
    let tampered = scratch("tampered.jsonl");
    let body: Vec<String> = std::fs::read_to_string(&manifest)
        .expect("manifest")
        .lines()
        .map(|l| {
            let mut v: Value = serde_json::from_str(l).expect("json line");
            if v["claim_id"] == fx.p3.to_string() {
                v["properties"]["owner_note"] = json!("not residue");
            }
            v.to_string()
        })
        .collect();
    std::fs::write(&tampered, body.join("\n") + "\n").expect("write tampered");
    let r = run_op(
        &pool,
        &[
            "reverse-legacy-dedup-residue",
            "--manifest",
            p(&tampered),
            "--apply",
        ],
    )
    .await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(r.stderr.contains("is not a deduped_* key"), "{}", r.show());
    assert_eq!(snapshot(&pool).await, stripped, "a refused reversal wrote");

    // A row changed since the strip is held by the reversal.
    sqlx::query(
        "UPDATE claims SET properties = properties || '{\"deduped_by\": \"x\"}' WHERE id = $1",
    )
    .bind(fx.p6)
    .execute(&pool)
    .await
    .expect("touch p6");
    // So is one sealed since: a sealed claim is not edited in place (and never
    // public).
    sqlx::query(
        "UPDATE claims SET visibility = 'group', \
                owner_group_id = (SELECT owner_group_id FROM claims WHERE id = $2) \
          WHERE id = $1",
    )
    .bind(fx.p5)
    .bind(fx.cross_target)
    .execute(&pool)
    .await
    .expect("restrict p5");
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) \
         SELECT owner_group_id, 0, 'active' FROM claims WHERE id = $1 ON CONFLICT DO NOTHING",
    )
    .bind(fx.p5)
    .execute(&pool)
    .await
    .expect("key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         SELECT id, owner_group_id, 0, 'fully_private', decode('0badc0de', 'hex') \
           FROM claims WHERE id = $1",
    )
    .bind(fx.p5)
    .execute(&pool)
    .await
    .expect("seal p5");
    let r = run_op(
        &pool,
        &[
            "reverse-legacy-dedup-residue",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(r.stdout.contains("restored 3; held 2"), "{}", r.show());
    let restored = snapshot(&pool).await;
    assert_eq!(
        restored[&fx.p5], stripped[&fx.p5],
        "the sealed claim changed"
    );
    for id in [fx.p2, fx.p3, fx.p4] {
        assert_eq!(
            restored[&id], before[&id],
            "{id} not restored byte for byte"
        );
    }
    assert_ne!(restored[&fx.p6], before[&fx.p6]);
    assert_eq!(events(&pool, "claim.legacy_dedup_strip_reversed").await, 1);
}

/// `--convert-exact` collapses each P1 row into its survivor through the
/// audited act (the chain into its end), leaves the cross-group pair current,
/// and an un-mark of a converted row sticks: the next run holds it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_conversion_marks_p1_and_an_unmark_sticks(pool: PgPool) {
    let fx = seed(&pool).await;
    let agent = fx.agent.to_string();
    let manifest = scratch("convert.jsonl");
    let r = run_op(
        &pool,
        &[
            "legacy-dedup-residue",
            "--convert-exact",
            "--acting-agent",
            &agent,
            "--apply",
            "--confirm-count",
            "3",
            "--manifest-out",
            p(&manifest),
            "--reason",
            "test convert",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("APPLIED: converted 3 pair(s)"),
        "{}",
        r.show()
    );
    let s = snapshot(&pool).await;
    for (dup, survivor) in [
        (fx.p1, fx.p1_target),
        (fx.chain_a, fx.chain_c),
        (fx.chain_b, fx.chain_c),
    ] {
        assert_eq!((s[&dup].2, s[&dup].3), (false, Some(survivor)), "{dup}");
        let tool: Option<String> = sqlx::query_scalar(
            "SELECT properties->'dedup'->>'tool' FROM edges \
              WHERE source_id = $1 AND target_id = $2 AND relationship = 'same_as' \
                AND valid_to IS NULL",
        )
        .bind(dup)
        .bind(survivor)
        .fetch_optional(&pool)
        .await
        .expect("identity edge");
        assert_eq!(tool.as_deref(), Some("legacy-dedup-residue"), "{dup}");
    }
    assert!(s[&fx.cross].2, "the cross-group row was converted");
    assert!(s[&fx.p2].2 && s[&fx.chain_c].2 && s[&fx.p1_target].2);
    assert_eq!(events(&pool, "claim.legacy_dedup_converted").await, 1);
    let applied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.admin_applied' \
            AND details->'replay_of'->>'replayed_by' = 'legacy-dedup-residue'",
    )
    .fetch_one(&pool)
    .await
    .expect("applied rows");
    assert_eq!(applied, 3, "each conversion's cascade answers its deferral");

    // Un-mark one conversion: it is current again, with a retracted edge.
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    ClaimRepository::unmark_duplicate_act_conn(&mut conn, &viewer, ClaimId::from_uuid(fx.p1))
        .await
        .expect("a converted claim is un-markable");
    drop(conn);
    let r = run_op(&pool, &["legacy-dedup-residue"]).await;
    assert_eq!(
        r.line("CLASS P1_into_current_same_hash"),
        "CLASS P1_into_current_same_hash: 2; held: identity_edge 1, cross_group 1; to convert 0 \
         (via_chain 0)",
        "{}",
        r.show()
    );
}

/// Two pairs of claims, `[survivor, duplicate]`, all public and in `group`.
/// When one pair's duplicate is retired, the other pair's claim at
/// `narrowed` (0: survivor, 1: duplicate) becomes a group claim, whichever
/// pair is taken first: a change between the census and the second act.
async fn seed_narrowed_pairs(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    narrowed: usize,
) -> [[Uuid; 2]; 2] {
    let mut pairs = [[Uuid::nil(); 2]; 2];
    for (i, pair) in pairs.iter_mut().enumerate() {
        for id in pair.iter_mut() {
            let text = format!("narrowed {narrowed} pair {i}");
            *id = fixture::seed_public_claim(pool, agent, &text).await;
            sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
                .bind(*id)
                .bind(group)
                .execute(pool)
                .await
                .expect("one owner group");
        }
    }
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION public.test_narrow() RETURNS trigger LANGUAGE plpgsql AS $f$ \
         BEGIN \
           UPDATE public.claims SET visibility = 'group' \
            WHERE id = CASE NEW.id WHEN '{d0}' THEN '{n1}'::uuid WHEN '{d1}' THEN '{n0}'::uuid END; \
           RETURN NULL; \
         END $f$; \
         CREATE OR REPLACE TRIGGER test_narrow AFTER UPDATE OF is_current ON public.claims \
         FOR EACH ROW WHEN (OLD.is_current AND NOT NEW.is_current) \
         EXECUTE FUNCTION public.test_narrow();",
        d0 = pairs[0][1],
        d1 = pairs[1][1],
        n0 = pairs[0][narrowed],
        n1 = pairs[1][narrowed],
    ))
    .execute(pool)
    .await
    .expect("install the narrowing trigger");
    pairs
}

/// The verb's own act refuses a pair of one owner group whose visibilities
/// came to differ after the census listed it: once for the duplicate and once
/// for the survivor. The pair is counted as changed and left as it is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_narrowed_after_the_census_is_not_collapsed(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "narrowed-pairs").await;
    let agent_arg = agent.to_string();
    for narrowed in [1, 0] {
        let pairs = seed_narrowed_pairs(&pool, agent, group, narrowed).await;
        for [survivor, dup] in pairs {
            mark_legacy(&pool, dup, Some(survivor.to_string())).await;
        }
        let manifest = scratch(&format!("narrowed-{narrowed}.jsonl"));
        let r = run_op(
            &pool,
            &[
                "legacy-dedup-residue",
                "--convert-exact",
                "--acting-agent",
                &agent_arg,
                "--apply",
                "--confirm-count",
                "2",
                "--manifest-out",
                p(&manifest),
                "--reason",
                "test narrowed",
            ],
        )
        .await;
        // `--confirm-count 2` was accepted, so the census listed both pairs.
        assert!(
            r.stdout.contains("APPLIED: converted 1 pair(s)")
                && r.stdout
                    .contains("1 changed since the census, 0 failure(s)"),
            "narrowed={narrowed}: {}",
            r.show()
        );
        let manifest = std::fs::read_to_string(&manifest).expect("manifest");
        assert!(
            manifest.contains("different owner groups or visibilities"),
            "narrowed={narrowed}: {manifest}"
        );
        let s = snapshot(&pool).await;
        let mut left = 0;
        for [survivor, dup] in pairs {
            assert_eq!((s[&survivor].2, s[&survivor].3), (true, None), "{survivor}");
            match (s[&dup].2, s[&dup].3) {
                (true, None) => left += 1,
                collapsed => assert_eq!(collapsed, (false, Some(survivor)), "{dup}"),
            }
        }
        assert_eq!(left, 1, "narrowed={narrowed}: {}", r.show());
    }
}
