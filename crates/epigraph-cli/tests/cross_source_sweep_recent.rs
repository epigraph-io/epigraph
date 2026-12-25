//! `cross_source_sweep --recent` (backlog efc1d318), driven through the two
//! library calls the binary makes in that mode (`select_recent_seeds`, then
//! `sweep_seeds`) on a `#[sqlx::test]` database migrated 001 -> head, with a
//! mock verifier in place of the reranker.
//!
//! What is pinned:
//!
//! * a fresh claim whose near neighbour is an older, already-scanned claim
//!   from another source is the ONLY seed the drain picks, and one drain pass
//!   writes a `contradicts` match candidate (and edge) for the pair and stamps
//!   the seed, so the next pass selects nothing;
//! * the selection (under the served `[matcher.eligibility]`) keeps an
//!   unlabelled claim and a topic-labelled one, and drops a `status` marker
//!   claim, a `telemetry` claim, a `journal-status` claim (a
//!   `STATUS_CLAIM_LABELS` entry), a `workflow_step` and a `daily-journal`
//!   claim (matcher `exclude_labels`), a host-provenance `event` claim, a
//!   claim with no embedding, an already-stamped claim, a non-current claim
//!   and a claim older than the window; a wider window picks the older claim
//!   up; the cap takes the oldest first;
//! * with the matcher's gate turned off (`exclude_labels = []`, which also
//!   turns off its `event` filter) the matcher-only drops come back, while
//!   the status claims and the unembedded claim stay out;
//! * a seed the run did not reach before its cap on model calls stays due;
//! * a pair the verifier was asked about and did not answer keeps its seed
//!   due, while the seed of an answered pair is stamped;
//! * neither seed selection (`--recent` nor the default sweep's) takes a
//!   structural claim (`properties.level` 0, 1 or 2), whatever the label
//!   gate says (backlog 642a3c93);
//! * the default sweep neither takes nor stamps a claim with no `embedding`,
//!   and takes it once it is embedded.

#![cfg(feature = "db")]

use async_trait::async_trait;
use epigraph_cli::cross_source_recent::{
    select_due_seeds, select_recent_seeds, sweep_seeds, SweepInputs,
};
use epigraph_engine::matching::calibration::{EligibilityConfig, MatcherConfig};
use epigraph_engine::matching::verifier::{Verdict, VerifierClient, VerifyReport};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

const DAY: Duration = Duration::from_secs(86_400);

async fn insert_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, created_at, updated_at)
         VALUES ($1, sha256($1::text::bytea), NOW(), NOW())",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("agent");
    id
}

/// One claim row. `age` backdates `created_at`; `stamped` sets
/// `last_match_scan_at`; `embedding: None` leaves it NULL (required for a
/// non-current claim by migration 052's CHECK); `event` sets the
/// host-provenance `properties.event` marker.
struct Claim<'a> {
    agent: Uuid,
    labels: &'a [&'a str],
    age: &'a str,
    stamped: bool,
    is_current: bool,
    paper_doi: &'a str,
    embedding: Option<f32>,
    event: Option<&'a str>,
    /// `properties.level`: 0 thesis, 1 section, 2 paragraph, 3 atom.
    level: Option<i32>,
}

impl<'a> Claim<'a> {
    fn fresh(agent: Uuid) -> Self {
        Self {
            agent,
            labels: &[],
            age: "1 hour",
            stamped: false,
            is_current: true,
            paper_doi: "10.1/recent-default",
            embedding: Some(0.5),
            event: None,
            level: None,
        }
    }
}

async fn insert_claim(pool: &PgPool, c: Claim<'_>) -> Uuid {
    let id = Uuid::new_v4();
    let content = format!("claim {id}");
    let emb = c
        .embedding
        .map(|x| format!("[{}]", vec![x.to_string(); 1536].join(",")));
    let labels: Vec<String> = c.labels.iter().map(|s| (*s).to_string()).collect();
    let mut properties = serde_json::json!({ "paper_doi": c.paper_doi });
    if let Some(e) = c.event {
        properties["event"] = serde_json::json!(e);
    }
    if let Some(l) = c.level {
        properties["level"] = serde_json::json!(l);
    }
    sqlx::query(
        "INSERT INTO claims
           (id, content, content_hash, truth_value, agent_id, properties, embedding,
            labels, is_current, created_at, last_match_scan_at)
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, $4, $5::vector,
                 $6, $7, now() - $8::interval,
                 CASE WHEN $9 THEN now() - INTERVAL '1 hour' END)",
    )
    .bind(id)
    .bind(&content)
    .bind(c.agent)
    .bind(properties)
    .bind(emb)
    .bind(&labels)
    .bind(c.is_current)
    .bind(c.age)
    .bind(c.stamped)
    .execute(pool)
    .await
    .expect("claim");
    id
}

/// Every pair is judged a contradiction.
struct AlwaysContradictsVerifier;

#[async_trait]
impl VerifierClient for AlwaysContradictsVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        Ok(pairs
            .iter()
            .map(|(a, b)| {
                Some(Verdict {
                    source_id: *a,
                    target_id: *b,
                    relationship: "contradicts".to_string(),
                    strength: 0.85,
                    rationale: "negation".to_string(),
                })
            })
            .collect())
    }
}

/// The served calibration with the bands lowered so the single-feature 0.40
/// score of an identical-embedding cross-source pair lands in the mid band,
/// where the verifier decides (as in epigraph-engine's pipeline_end_to_end).
fn mid_band_config() -> MatcherConfig {
    let mut cfg = served_config();
    cfg.bands.high = 0.50;
    cfg.bands.mid = 0.30;
    cfg
}

/// The repo's served `calibration.toml`, as the binary loads it by default.
fn served_config() -> MatcherConfig {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../calibration.toml");
    MatcherConfig::load_from(&p).expect("load calibration.toml")
}

#[sqlx::test(migrations = "../../migrations")]
async fn recent_drain_finds_a_fresh_contradiction_then_stamps_it(pool: PgPool) {
    let old_agent = insert_agent(&pool).await;
    let new_agent = insert_agent(&pool).await;

    // An existing claim, scanned long ago and well outside the window.
    let peer = insert_claim(
        &pool,
        Claim {
            age: "30 days",
            stamped: true,
            paper_doi: "10.1/old-source",
            embedding: Some(1.0),
            ..Claim::fresh(old_agent)
        },
    )
    .await;
    // A just-written claim from another source, same neighbourhood.
    let fresh = insert_claim(
        &pool,
        Claim {
            paper_doi: "10.1/new-source",
            embedding: Some(1.0),
            ..Claim::fresh(new_agent)
        },
    )
    .await;

    let eligibility = served_config().eligibility;
    let seeds = select_recent_seeds(&pool, DAY, 200, &eligibility)
        .await
        .expect("select");
    assert_eq!(seeds, vec![fresh], "only the fresh, unscanned claim is due");

    // The sweep's own authority: a bypass viewer (backlog c6a964f8).
    let scoped = viewer_fixture::scoped_pool(&pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance session");
    let report = sweep_seeds(
        &pool,
        &mut session,
        &seeds,
        SweepInputs {
            cfg: mid_band_config(),
            verifier: Box::new(AlwaysContradictsVerifier),
            auto_promote: true,
            probe_embedder: None,
            max_model_calls: usize::MAX,
            stamp: true,
        },
    )
    .await
    .expect("sweep");
    assert!(
        report.mid_band >= 1,
        "the pair reached the verifier: {report:?}"
    );

    let (lo, hi) = if fresh < peer {
        (fresh, peer)
    } else {
        (peer, fresh)
    };
    let verdict: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT verifier_verdict FROM match_candidates WHERE claim_a = $1 AND claim_b = $2",
    )
    .bind(lo)
    .bind(hi)
    .fetch_optional(&pool)
    .await
    .expect("candidate");
    assert_eq!(
        verdict.and_then(|v| v.0).as_deref(),
        Some("contradicts"),
        "one --recent pass must record the fresh contradiction as a match candidate"
    );
    let contradicts: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE relationship = 'contradicts'
           AND ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1))",
    )
    .bind(fresh)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("edge count");
    assert_eq!(contradicts.0, 1, "auto_promote wires the contradicts edge");

    let stamped: (bool,) =
        sqlx::query_as("SELECT last_match_scan_at IS NOT NULL FROM claims WHERE id = $1")
            .bind(fresh)
            .fetch_one(&pool)
            .await
            .expect("stamp");
    assert!(stamped.0, "the drained seed is stamped");
    let again = select_recent_seeds(&pool, DAY, 200, &eligibility)
        .await
        .expect("select");
    assert!(again.is_empty(), "the next pass has nothing due: {again:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn recent_selection_skips_status_scanned_superseded_and_old_claims(pool: PgPool) {
    let a = insert_agent(&pool).await;

    let plain = insert_claim(
        &pool,
        Claim {
            age: "2 hours",
            ..Claim::fresh(a)
        },
    )
    .await;
    let topic = insert_claim(
        &pool,
        Claim {
            labels: &["physics"],
            ..Claim::fresh(a)
        },
    )
    .await;
    // Dropped by the status-label filter, whatever the matcher config.
    let mut status_drops = Vec::new();
    for labels in [
        &["status"][..],
        &["telemetry"],
        &["notes", "journal-status"],
    ] {
        status_drops.push(
            insert_claim(
                &pool,
                Claim {
                    labels,
                    ..Claim::fresh(a)
                },
            )
            .await,
        );
    }
    // Dropped only because the matcher's eligibility gate would drop them.
    let workflow = insert_claim(
        &pool,
        Claim {
            labels: &["workflow_step"],
            ..Claim::fresh(a)
        },
    )
    .await;
    let journal = insert_claim(
        &pool,
        Claim {
            labels: &["daily-journal"],
            ..Claim::fresh(a)
        },
    )
    .await;
    let event = insert_claim(
        &pool,
        Claim {
            event: Some("session_end"),
            ..Claim::fresh(a)
        },
    )
    .await;
    let unembedded = insert_claim(
        &pool,
        Claim {
            embedding: None,
            ..Claim::fresh(a)
        },
    )
    .await;
    let stamped = insert_claim(
        &pool,
        Claim {
            stamped: true,
            ..Claim::fresh(a)
        },
    )
    .await;
    let superseded = insert_claim(
        &pool,
        Claim {
            is_current: false,
            embedding: None,
            ..Claim::fresh(a)
        },
    )
    .await;
    let old = insert_claim(
        &pool,
        Claim {
            age: "2 days",
            ..Claim::fresh(a)
        },
    )
    .await;

    let served = served_config().eligibility;
    assert!(
        served.exclude_labels.iter().any(|l| l == "workflow_step")
            && served.exclude_labels.iter().any(|l| l == "daily-journal"),
        "the fixture assumes the served calibration excludes these: {served:?}"
    );
    let seeds = select_recent_seeds(&pool, DAY, 200, &served)
        .await
        .expect("select");
    assert_eq!(
        seeds,
        vec![plain, topic],
        "kept: unlabelled and topic-labelled, oldest first; dropped: status \
         {status_drops:?}, workflow_step {workflow}, daily-journal {journal}, \
         event {event}, unembedded {unembedded}, stamped {stamped}, \
         superseded {superseded}, old {old}"
    );

    let wide = select_recent_seeds(&pool, 3 * DAY, 200, &served)
        .await
        .expect("select wide");
    assert_eq!(wide, vec![old, plain, topic], "the window is the caller's");

    let capped = select_recent_seeds(&pool, DAY, 1, &served)
        .await
        .expect("select capped");
    assert_eq!(capped, vec![plain], "the cap takes the oldest first");

    // With the matcher's gate off, the drain mirrors it: the matcher-only
    // drops come back, the status and unembedded claims stay out.
    let gate_off = EligibilityConfig {
        exclude_labels: vec![],
    };
    let mut open = select_recent_seeds(&pool, DAY, 200, &gate_off)
        .await
        .expect("select gate off");
    open.sort_unstable();
    let mut expected = vec![plain, topic, workflow, journal, event];
    expected.sort_unstable();
    assert_eq!(
        open, expected,
        "exclude_labels = [] keeps workflow_step, daily-journal and event claims"
    );
}

/// Backlog 642a3c93: a structural claim (thesis, section or paragraph,
/// `properties.level` 0, 1 or 2) can never be a match candidate, so neither
/// seed selection spends the cap (or the stance-probe embedding calls) on
/// one. Atoms (level 3) and claims with no level are kept; the rule holds
/// with the label gate off. The default sweep's selection
/// (`select_due_seeds`) takes stale-stamped claims too, newest first.
#[sqlx::test(migrations = "../../migrations")]
async fn seed_selection_skips_structural_claims(pool: PgPool) {
    let a = insert_agent(&pool).await;
    let mut structural = Vec::new();
    for level in [0, 1, 2] {
        structural.push(
            insert_claim(
                &pool,
                Claim {
                    level: Some(level),
                    ..Claim::fresh(a)
                },
            )
            .await,
        );
    }
    let atom = insert_claim(
        &pool,
        Claim {
            level: Some(3),
            age: "3 hours",
            ..Claim::fresh(a)
        },
    )
    .await;
    let plain = insert_claim(
        &pool,
        Claim {
            age: "2 hours",
            ..Claim::fresh(a)
        },
    )
    .await;

    for eligibility in [
        served_config().eligibility,
        EligibilityConfig {
            exclude_labels: vec![],
        },
    ] {
        let seeds = select_recent_seeds(&pool, DAY, 200, &eligibility)
            .await
            .expect("select recent");
        assert_eq!(
            seeds,
            vec![atom, plain],
            "--recent keeps the atom and the unlevelled claim, oldest first, and drops \
             structural {structural:?} (exclude_labels = {:?})",
            eligibility.exclude_labels
        );
    }

    let due = select_due_seeds(&pool, 200).await.expect("select due");
    assert_eq!(
        due,
        vec![plain, atom],
        "the default sweep keeps the unlevelled claim and the atom, newest first, and \
         drops structural {structural:?}"
    );
}

/// A claim whose embedding has not arrived is not due. Selected, it would be
/// paired with arbitrary claims (its nearest-neighbour read has no vector to
/// rank by) and stamped, which hides it for 7 days after it is embedded.
/// `embedding_3072` alone does not make it due: the matcher reads `embedding`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_default_sweep_waits_for_a_claims_embedding(pool: PgPool) {
    let a = insert_agent(&pool).await;
    let embedded = insert_claim(&pool, Claim::fresh(a)).await;
    let mut late = Vec::new();
    for stale_stamp in [false, true] {
        let id = insert_claim(
            &pool,
            Claim {
                embedding: None,
                ..Claim::fresh(a)
            },
        )
        .await;
        sqlx::query(
            "UPDATE claims
             SET embedding_3072 = $2::vector,
                 last_match_scan_at = CASE WHEN $3 THEN now() - INTERVAL '8 days' END
             WHERE id = $1",
        )
        .bind(id)
        .bind(format!("[{}]", vec!["0.5"; 3072].join(",")))
        .bind(stale_stamp)
        .execute(&pool)
        .await
        .expect("3072-d vector and stamp");
        late.push(id);
    }

    let due = select_due_seeds(&pool, 200).await.expect("select due");
    assert_eq!(due, vec![embedded], "unembedded {late:?} must wait");

    let scoped = viewer_fixture::scoped_pool(&pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance session");
    sweep_seeds(
        &pool,
        &mut session,
        &due,
        SweepInputs {
            cfg: served_config(),
            verifier: Box::new(AlwaysContradictsVerifier),
            auto_promote: false,
            probe_embedder: None,
            max_model_calls: usize::MAX,
            stamp: true,
        },
    )
    .await
    .expect("sweep");
    let just_stamped: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims WHERE last_match_scan_at > now() - INTERVAL '1 hour'",
    )
    .fetch_all(&pool)
    .await
    .expect("stamps");
    assert_eq!(just_stamped, vec![embedded], "only the seed is stamped");

    sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = ANY($1)")
        .bind(&late)
        .bind(format!("[{}]", vec!["0.5"; 1536].join(",")))
        .execute(&pool)
        .await
        .expect("embed");
    let mut due = select_due_seeds(&pool, 200).await.expect("select due");
    due.sort_unstable();
    late.sort_unstable();
    assert_eq!(due, late, "due as soon as they are embedded");
}

/// Answers every pair that does not touch `silent_on`, and reports the ones
/// that do as asked and unanswered: one failed batch among good ones.
struct PartlyFailingVerifier {
    silent_on: Uuid,
}

#[async_trait]
impl VerifierClient for PartlyFailingVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        let answers = AlwaysContradictsVerifier.verify(pairs).await?;
        Ok(pairs
            .iter()
            .zip(answers)
            .map(|(&(a, b), v)| v.filter(|_| a != self.silent_on && b != self.silent_on))
            .collect())
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        let unanswered = pairs
            .iter()
            .copied()
            .filter(|&(a, b)| a == self.silent_on || b == self.silent_on)
            .collect();
        Ok(VerifyReport {
            slots: self.verify(pairs).await?,
            unanswered,
            silent: vec![],
            unreadable: false,
            model_calls: 1,
            call_failed: true,
        })
    }
}

/// Two fresh claims, each with one match of its own.
async fn two_matched_seeds(pool: &PgPool) -> [Uuid; 2] {
    let mut seeds = Vec::new();
    // Two seed/peer pairs whose embeddings are orthogonal to each other,
    // each peer already scanned, each side from its own source.
    for (axis, dois) in [(0, ["10.1/a1", "10.1/a2"]), (1, ["10.1/b1", "10.1/b2"])] {
        for (doi, stamped) in dois.into_iter().zip([true, false]) {
            let agent = insert_agent(pool).await;
            let id = insert_claim(
                pool,
                Claim {
                    paper_doi: doi,
                    stamped,
                    ..Claim::fresh(agent)
                },
            )
            .await;
            let mut v = vec!["0"; 1536];
            v[axis] = "1";
            sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = $1")
                .bind(id)
                .bind(format!("[{}]", v.join(",")))
                .execute(pool)
                .await
                .expect("embedding");
            if !stamped {
                seeds.push(id);
            }
        }
    }
    [seeds[0], seeds[1]]
}

/// Answers about a pair unless it holds `refused`, and about nothing in a batch
/// that holds one. All pairs in one batch, one model call per batch.
struct Refuses {
    refused: Uuid,
    asked: Arc<std::sync::Mutex<Vec<usize>>>,
}

#[async_trait]
impl VerifierClient for Refuses {
    async fn verify(&self, _: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        unreachable!("the pipeline calls verify_reporting")
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        self.asked.lock().unwrap().push(pairs.len());
        if !pairs.iter().any(|&(a, b)| [a, b].contains(&self.refused)) {
            return OnePairPerCall.verify_reporting(pairs).await;
        }
        Ok(VerifyReport {
            slots: vec![None; pairs.len()],
            unanswered: pairs.to_vec(),
            model_calls: 1,
            ..VerifyReport::default()
        })
    }
}

/// A batch the model declines is asked about pair by pair, so its other pair
/// gets a verdict. The declined pair is reported, and its seed is finished for
/// this round like the other one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declined_pair_does_not_hold_up_the_others(pool: PgPool) {
    let [refused, _] = two_matched_seeds(&pool).await;
    let eligibility = served_config().eligibility;
    let due = || select_recent_seeds(&pool, DAY, 200, &eligibility);
    let scoped = viewer_fixture::scoped_pool(&pool).await;
    // The first run ends before either pair was asked about alone.
    for (cap, finished) in [(1, false), (3, true)] {
        let seeds = due().await.expect("select");
        assert_eq!(
            seeds.len(),
            2,
            "both are due before the run capped at {cap}"
        );
        let mut session = scoped
            .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
            .await
            .expect("maintenance session");
        let asked = Arc::default();
        let report = sweep_seeds(
            &pool,
            &mut session,
            &seeds,
            SweepInputs {
                cfg: mid_band_config(),
                verifier: Box::new(Refuses {
                    refused,
                    asked: Arc::clone(&asked),
                }),
                auto_promote: true,
                probe_embedder: None,
                stamp: true,
                max_model_calls: cap,
            },
        )
        .await
        .expect("a refusal is not an outage");
        let shape = (
            report.promoted,
            report.unanswered_pairs.len(),
            report.given_up_pairs.len(),
            report.unasked_pairs.len(),
        );
        if finished {
            assert_eq!(*asked.lock().unwrap(), vec![2, 1, 1]);
            assert_eq!(shape, (1, 1, 1, 0), "{report:?}");
        } else {
            assert_eq!(*asked.lock().unwrap(), vec![2]);
            assert_eq!(shape, (0, 0, 0, 2), "{report:?}");
        }
        assert_eq!(due().await.expect("select").is_empty(), finished);
    }
}

/// A partial verifier failure leaves the seed of the unanswered pair due, so
/// the next drain asks again; the seed whose pair was answered is stamped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seed_with_an_unanswered_pair_stays_due(pool: PgPool) {
    let [answered, unanswered] = two_matched_seeds(&pool).await;
    let eligibility = served_config().eligibility;
    let mut seeds = select_recent_seeds(&pool, DAY, 200, &eligibility)
        .await
        .expect("select");
    seeds.sort_unstable();
    let mut both = vec![answered, unanswered];
    both.sort_unstable();
    assert_eq!(seeds, both, "CALIBRATION: both fresh claims are due");

    let scoped = viewer_fixture::scoped_pool(&pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance session");
    let report = sweep_seeds(
        &pool,
        &mut session,
        &seeds,
        SweepInputs {
            cfg: mid_band_config(),
            verifier: Box::new(PartlyFailingVerifier {
                silent_on: unanswered,
            }),
            auto_promote: true,
            probe_embedder: None,
            max_model_calls: usize::MAX,
            stamp: true,
        },
    )
    .await
    .expect("sweep");
    assert_eq!(
        report.promoted, 1,
        "the answered pair is acted on: {report:?}"
    );
    assert_eq!(report.unanswered_pairs.len(), 1, "{report:?}");

    let due = select_recent_seeds(&pool, DAY, 200, &eligibility)
        .await
        .expect("select");
    assert_eq!(due, vec![unanswered], "only the unanswered seed stays due");
}

/// One pair per batch, one model call per batch, every answer a contradiction.
struct OnePairPerCall;

#[async_trait]
impl VerifierClient for OnePairPerCall {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        AlwaysContradictsVerifier.verify(pairs).await
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        Ok(VerifyReport {
            slots: self.verify(pairs).await?,
            model_calls: 1,
            ..VerifyReport::default()
        })
    }

    async fn batches(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Vec<usize>>> {
        Ok((0..pairs.len()).map(|i| vec![i]).collect())
    }
}

/// A seed the run did not reach before its cap on model calls stays due, and
/// the next run finishes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seed_beyond_the_cap_on_model_calls_stays_due(pool: PgPool) {
    two_matched_seeds(&pool).await;
    let eligibility = served_config().eligibility;
    let mut due = select_recent_seeds(&pool, DAY, 200, &eligibility)
        .await
        .expect("select");
    assert_eq!(due.len(), 2, "CALIBRATION: both fresh claims are due");

    let scoped = viewer_fixture::scoped_pool(&pool).await;
    for unasked in [1, 0] {
        let mut session = scoped
            .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
            .await
            .expect("maintenance session");
        let report = sweep_seeds(
            &pool,
            &mut session,
            &due,
            SweepInputs {
                cfg: mid_band_config(),
                verifier: Box::new(OnePairPerCall),
                auto_promote: true,
                probe_embedder: None,
                stamp: true,
                max_model_calls: 1,
            },
        )
        .await
        .expect("sweep");
        assert_eq!(
            (report.promoted, report.unasked_pairs.len()),
            (1, unasked),
            "{report:?}"
        );
        let left = select_recent_seeds(&pool, DAY, 200, &eligibility)
            .await
            .expect("select");
        assert_eq!(left, due[1..], "the first seed is stamped, the rest is due");
        due = left;
    }
}

/// One pair per call. Answers every call but the `stop_at`th, which it signals
/// and never returns from.
struct StopsAt {
    stop_at: usize,
    stopped: Arc<tokio::sync::Notify>,
    asked: Arc<std::sync::Mutex<Vec<(Uuid, Uuid)>>>,
}

#[async_trait]
impl VerifierClient for StopsAt {
    async fn verify(&self, _: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        unreachable!("the pipeline calls verify_reporting")
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        let call = {
            let mut asked = self.asked.lock().unwrap();
            asked.extend_from_slice(pairs);
            asked.len()
        };
        if call == self.stop_at {
            self.stopped.notify_one();
            std::future::pending::<()>().await;
        }
        OnePairPerCall.verify_reporting(pairs).await
    }

    fn verifier_id(&self) -> Option<String> {
        Some("stops-at".to_string())
    }

    async fn batches(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Vec<usize>>> {
        OnePairPerCall.batches(pairs).await
    }
}

/// A run killed while it waits for an answer stamps no seed. The next one asks
/// only about the pairs without a verdict and finishes every seed. Both runs
/// stage, so no edge stands in for the stored verdict.
#[sqlx::test(migrations = "../../migrations")]
async fn a_killed_run_is_taken_up_where_it_stopped(pool: PgPool) {
    two_matched_seeds(&pool).await;
    let eligibility = served_config().eligibility;
    let due = || select_recent_seeds(&pool, DAY, 200, &eligibility);
    let seeds = due().await.expect("select");
    assert_eq!(seeds.len(), 2, "CALIBRATION: both fresh claims are due");

    let scoped = viewer_fixture::scoped_pool(&pool).await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stopped = Arc::new(tokio::sync::Notify::new());
    for stop_at in [2, usize::MAX] {
        let mut session = scoped
            .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
            .await
            .expect("maintenance session");
        let sweep = sweep_seeds(
            &pool,
            &mut session,
            &seeds,
            SweepInputs {
                cfg: mid_band_config(),
                verifier: Box::new(StopsAt {
                    stop_at,
                    stopped: stopped.clone(),
                    asked: asked.clone(),
                }),
                auto_promote: false,
                probe_embedder: None,
                stamp: true,
                max_model_calls: usize::MAX,
            },
        );
        tokio::select! {
            outcome = sweep => {
                let report = outcome.expect("the second run finishes");
                assert_eq!(stop_at, usize::MAX);
                assert_eq!((report.staged, report.verdicts_reused), (2, 1), "{report:?}");
            }
            () = stopped.notified() => {
                assert_eq!(stop_at, 2);
                assert_eq!(due().await.expect("select").len(), 2, "nothing is stamped");
            }
        }
    }
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert_eq!(asked[1], asked[2], "only the interrupted call is repeated");
    assert!(due().await.expect("select").is_empty(), "both are finished");
}
