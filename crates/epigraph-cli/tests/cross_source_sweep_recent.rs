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
//!   claim (alone or beside another label), a `telemetry` claim, a
//!   `workflow_step` and a `daily-journal` claim (matcher `exclude_labels`), a
//!   host-provenance `event` claim, a claim with no embedding, an already-stamped claim, a non-current claim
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
//!   gate says (backlog 642a3c93), nor a claim that waits for review or was
//!   rejected;
//! * the default sweep neither takes nor stamps a claim with no `embedding`,
//!   and takes it once it is embedded;
//! * the never-scanned count `system_stats` reports is the number of claims
//!   the default sweep would take from a corpus it has not scanned.

#![cfg(feature = "db")]

use async_trait::async_trait;
use epigraph_cli::cross_source_recent::{
    due_seeds_sql, select_due_seeds, select_recent_seeds, sweep_seeds, SweepInputs,
};
use epigraph_engine::matching::calibration::{EligibilityConfig, MatcherConfig};
use epigraph_engine::matching::pipeline::{NoUsableVerdict, RunReport};
use epigraph_engine::matching::verifier::{
    ClaimCheck, ControlReport, Verdict, VerifierClient, VerifyReport,
};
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

/// Two fresh claims that are not committed: one waits for review, one was
/// rejected (migration 417).
async fn uncommitted_claims(pool: &PgPool, agent: Uuid) -> [Uuid; 2] {
    let rows = [
        insert_claim(pool, Claim::fresh(agent)).await,
        insert_claim(pool, Claim::fresh(agent)).await,
    ];
    // Planted: a committed row does not become a candidate.
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = 'candidate' WHERE id = '{}'; \
         UPDATE claims SET candidate_state = 'rejected', candidate_decided_by = agent_id, \
                candidate_decided_at = now(), candidate_reason = 'no' WHERE id = '{}'; \
         RESET session_replication_role;",
        rows[0], rows[1]
    ))
    .execute(pool)
    .await
    .expect("plant the states");
    rows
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

/// The three places that state which claims the sweep takes each leave out a
/// claim that waits for review or was rejected: the default selection, the
/// `--recent` selection, and the never-scanned count of `system_stats`. Each is
/// compared with the one committed claim, not with the others, so a rule they
/// share cannot lose the filter unseen.
#[sqlx::test(migrations = "../../migrations")]
async fn no_sweep_selection_or_count_takes_an_uncommitted_claim(pool: PgPool) {
    let a = insert_agent(&pool).await;
    let committed = insert_claim(&pool, Claim::fresh(a)).await;
    uncommitted_claims(&pool, a).await;

    let due = select_due_seeds(&pool, 200).await.expect("select due");
    assert_eq!(due, vec![committed], "the default selection");
    let recent = select_recent_seeds(&pool, DAY, 200, &served_config().eligibility)
        .await
        .expect("select recent");
    assert_eq!(recent, vec![committed], "the --recent selection");
    let viewer = viewer_fixture::public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let status =
        epigraph_db::CorpusStatsRepository::cross_source_sweep_status_conn(&mut conn, &viewer)
            .await
            .expect("sweep status");
    assert_eq!(status.never_scanned, 1, "the never-scanned count");
}

/// `--recent` takes a claim that waited for review by when it was committed: a
/// commit inside the window brings in a claim created before it, and one
/// outside the window does not.
#[sqlx::test(migrations = "../../migrations")]
async fn recent_selection_counts_a_reviewed_claim_from_its_commit(pool: PgPool) {
    let a = insert_agent(&pool).await;
    let old = || Claim {
        age: "5 days",
        ..Claim::fresh(a)
    };
    let just_committed = insert_claim(&pool, old()).await;
    let long_committed = insert_claim(&pool, old()).await;
    let just_rejected = insert_claim(&pool, old()).await;
    let _never_waited = insert_claim(&pool, old()).await;
    for (claim, state, decided) in [
        (just_committed, "committed", "1 hour"),
        (long_committed, "committed", "3 days"),
        (just_rejected, "rejected", "1 hour"),
    ] {
        // Planted: a committed row takes no second decision.
        sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; \
             UPDATE claims SET candidate_state = '{state}', candidate_decided_by = agent_id, \
                    candidate_decided_at = now() - interval '{decided}', \
                    candidate_reason = 'reviewed' WHERE id = '{claim}'; \
             RESET session_replication_role;"
        ))
        .execute(&pool)
        .await
        .expect("plant the decision");
    }
    let seeds = select_recent_seeds(&pool, DAY, 200, &served_config().eligibility)
        .await
        .expect("select recent");
    assert_eq!(seeds, vec![just_committed]);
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
    for labels in [&["status"][..], &["telemetry"], &["notes", "status"]] {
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
/// Neither takes a claim that waits for review or was rejected.
#[sqlx::test(migrations = "../../migrations")]
async fn seed_selection_skips_structural_and_uncommitted_claims(pool: PgPool) {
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

    let uncommitted = uncommitted_claims(&pool, a).await;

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
             structural {structural:?} and uncommitted {uncommitted:?} (exclude_labels = {:?})",
            eligibility.exclude_labels
        );
    }

    let due = select_due_seeds(&pool, 200).await.expect("select due");
    assert_eq!(
        due,
        vec![plain, atom],
        "the default sweep keeps the unlevelled claim and the atom, newest first, and \
         drops structural {structural:?} and uncommitted {uncommitted:?}"
    );
}

/// `CorpusStatsRepository::cross_source_sweep_status_conn` counts with the
/// default sweep's own rule. Where nothing was ever stamped the two agree, and
/// the sweep's query holds no condition besides that rule and the due time: one
/// added there would leave the count behind, whatever claims this corpus holds.
#[sqlx::test(migrations = "../../migrations")]
async fn the_never_scanned_count_is_what_the_default_sweep_would_take(pool: PgPool) {
    async fn status(pool: &PgPool) -> epigraph_db::repos::corpus_stats::CrossSourceSweepStatus {
        let viewer = viewer_fixture::public_viewer(pool).await;
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::CorpusStatsRepository::cross_source_sweep_status_conn(&mut conn, &viewer)
            .await
            .expect("sweep status")
    }
    let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        words(&due_seeds_sql()),
        words(&format!(
            "SELECT id FROM claims \
              WHERE (last_match_scan_at IS NULL \
                     OR last_match_scan_at < now() - INTERVAL '7 days') \
                AND {} \
              ORDER BY created_at DESC LIMIT $2",
            epigraph_db::repos::corpus_stats::CROSS_SOURCE_SEED_RULE
        )),
        "a condition on the seeds belongs in CROSS_SOURCE_SEED_RULE, so that the count has it too"
    );

    let a = insert_agent(&pool).await;
    // No (superseded, embedded) row: migration 052's CHECK refuses one.
    for level in [None, Some(0), Some(1), Some(2), Some(3)] {
        for (is_current, embedding) in [(true, Some(0.5)), (true, None), (false, None)] {
            insert_claim(
                &pool,
                Claim {
                    level,
                    is_current,
                    embedding,
                    ..Claim::fresh(a)
                },
            )
            .await;
        }
    }
    uncommitted_claims(&pool, a).await;
    let due = select_due_seeds(&pool, 200).await.expect("select due");
    assert_eq!(
        due.len(),
        2,
        "calibration: the unlevelled claim and the atom"
    );
    let before = status(&pool).await;
    assert_eq!(before.never_scanned, 2);
    assert_eq!(before.last_scan_at, None);

    sqlx::query("UPDATE claims SET last_match_scan_at = now() WHERE id = $1")
        .bind(due[0])
        .execute(&pool)
        .await
        .expect("stamp");
    let after = status(&pool).await;
    assert_eq!(after.never_scanned, 1);
    assert!(after.last_scan_at.is_some());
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
    calls: Arc<std::sync::atomic::AtomicUsize>,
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
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let unanswered = pairs
            .iter()
            .copied()
            .filter(|&(a, b)| a == self.silent_on || b == self.silent_on)
            .collect();
        Ok(VerifyReport {
            slots: self.verify(pairs).await?,
            unanswered,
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

/// The pairs of each batch a verifier was asked about.
type Batches = Vec<Vec<(Uuid, Uuid)>>;

/// Answers about a pair unless it holds one of `refused`, and about nothing in a batch
/// that holds one. Up to ten pairs in a batch, one model call per batch. Keeps
/// the batches it was asked about.
struct Refuses {
    refused: Vec<Uuid>,
    /// Their calls fail instead.
    fails: bool,
    asked: Arc<std::sync::Mutex<Batches>>,
}

#[async_trait]
impl VerifierClient for Refuses {
    async fn verify(&self, _: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        unreachable!("the pipeline calls verify_reporting")
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        self.asked.lock().unwrap().push(pairs.to_vec());
        if !pairs
            .iter()
            .any(|(a, b)| self.refused.contains(a) || self.refused.contains(b))
        {
            return OnePairPerCall.verify_reporting(pairs).await;
        }
        Ok(VerifyReport {
            slots: vec![None; pairs.len()],
            unanswered: pairs.to_vec(),
            model_calls: 1,
            call_failed: self.fails,
        })
    }

    async fn ask_control(&self) -> anyhow::Result<ControlReport> {
        Ok(ControlReport {
            answered: true,
            model_calls: 1,
        })
    }

    async fn ask_about_claim(&self, claim: Uuid) -> anyhow::Result<ClaimCheck> {
        Ok(ClaimCheck {
            declined: self.refused.contains(&claim) && !self.fails,
            model_calls: 1,
            call_failed: self.refused.contains(&claim) && self.fails,
        })
    }

    fn verifier_id(&self) -> Option<String> {
        Some("refuses".to_string())
    }

    async fn batches(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Vec<usize>>> {
        let all: Vec<usize> = (0..pairs.len()).collect();
        Ok(all.chunks(10).map(<[usize]>::to_vec).collect())
    }
}

/// One stamping sweep of `seeds` by a [`Refuses`]: the outcome, and the batches
/// asked about.
async fn sweep_refusing(
    pool: &PgPool,
    seeds: &[Uuid],
    refused: &[Uuid],
    max_model_calls: usize,
) -> (anyhow::Result<RunReport>, Batches) {
    sweep_without(pool, seeds, refused, false, max_model_calls).await
}

/// [`sweep_refusing`], where the calls about `refused` fail if `fails`.
async fn sweep_without(
    pool: &PgPool,
    seeds: &[Uuid],
    refused: &[Uuid],
    fails: bool,
    max_model_calls: usize,
) -> (anyhow::Result<RunReport>, Batches) {
    let scoped = viewer_fixture::scoped_pool(pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance session");
    let asked = Arc::default();
    let outcome = sweep_seeds(
        pool,
        &mut session,
        seeds,
        SweepInputs {
            cfg: mid_band_config(),
            verifier: Box::new(Refuses {
                refused: refused.to_vec(),
                fails,
                asked: Arc::clone(&asked),
            }),
            auto_promote: false,
            probe_embedder: None,
            stamp: true,
            max_model_calls,
        },
    )
    .await;
    let asked = asked.lock().unwrap().clone();
    (outcome, asked)
}

async fn due(pool: &PgPool) -> Vec<Uuid> {
    select_recent_seeds(pool, DAY, 200, &served_config().eligibility)
        .await
        .expect("select")
}

/// A batch the model declines is asked about again in parts, so its other pair
/// gets a verdict. The declined pair is noted. Its seed has no verdict, so it is
/// finished by the next run, which asks nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declined_pair_does_not_hold_up_the_others(pool: PgPool) {
    let [refused, _] = two_matched_seeds(&pool).await;
    let seeds = due(&pool).await;
    assert_eq!(seeds.len(), 2, "CALIBRATION: both fresh claims are due");
    let (outcome, asked) = sweep_refusing(&pool, &seeds, &[refused], 9).await;
    let report = outcome.expect("one verdict is a result");
    let sizes: Vec<usize> = asked.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![2, 1, 1]);
    assert_eq!(
        (report.staged, report.given_up_pairs.len()),
        (1, 1),
        "{report:?}"
    );
    assert_eq!(due(&pool).await, vec![refused]);

    let (outcome, asked) = sweep_refusing(&pool, &[refused], &[refused], 9).await;
    let report = outcome.expect("nothing is left to ask");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(report.declined_before, 1, "{report:?}");
    assert!(due(&pool).await.is_empty(), "both are finished");
}

/// A fresh claim with `peers` scanned matches of its own, along `axis`, and an
/// ordinary one behind it with a single match.
async fn a_claim_with_many_matches(pool: &PgPool, peers: usize) -> [Uuid; 2] {
    let mut seeds = Vec::new();
    for (axis, peers, age) in [(0, peers, "2 hours"), (1, 1, "1 hour")] {
        for n in 0..=peers {
            let agent = insert_agent(pool).await;
            let id = insert_claim(
                pool,
                Claim {
                    paper_doi: &format!("10.1/{axis}-{n}"),
                    stamped: n > 0,
                    age,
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
            if n == 0 {
                seeds.push(id);
            }
        }
    }
    [seeds[0], seeds[1]]
}

/// The candidates with a verdict: those of `claim`, and the rest.
async fn recorded(pool: &PgPool, claim: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE $1 IN (claim_a, claim_b)), \
                count(*) FILTER (WHERE $1 NOT IN (claim_a, claim_b)) FROM match_candidates \
         WHERE verifier_verdict IS NOT NULL",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// Forgets what the sweeps recorded, and makes `seeds` due again.
async fn reset(pool: &PgPool, seeds: &[Uuid]) {
    sqlx::query("DELETE FROM match_candidates")
        .execute(pool)
        .await
        .expect("candidates");
    sqlx::query("UPDATE claims SET last_match_scan_at = NULL WHERE id = ANY($1)")
        .bind(seeds)
        .execute(pool)
        .await
        .expect("stamps");
}

/// Makes everything recorded so far `minutes` older.
async fn minutes_pass(pool: &PgPool, minutes: i32) {
    for sql in [
        "UPDATE claims SET created_at = created_at - make_interval(mins => $1), \
            last_match_scan_at = last_match_scan_at - make_interval(mins => $1)",
        "UPDATE match_candidates SET features = jsonb_set(features, '{failed_basis,at}', \
            to_jsonb((features #>> '{failed_basis,at}')::timestamptz - make_interval(mins => $1))) \
         WHERE features #>> '{failed_basis,at}' IS NOT NULL",
    ] {
        sqlx::query(sql)
            .bind(minutes)
            .execute(pool)
            .await
            .expect("time");
    }
}

const HOUR: i32 = 60;

/// Trouble with one claim that lasts for three quick runs parks nothing. Once its
/// calls work again, every pair gets its verdict, those that were never asked
/// about on their own included.
#[sqlx::test(migrations = "../../migrations")]
async fn a_short_outage_parks_no_pair(pool: PgPool) {
    let [claim, _] = a_claim_with_many_matches(&pool, 32).await;
    for _ in 0..3 {
        let seeds = due(&pool).await;
        let (outcome, _) = sweep_without(&pool, &seeds, &[claim], true, 50).await;
        if let Err(e) = outcome {
            assert!(e.is::<NoUsableVerdict>(), "{e}");
        }
    }
    assert_eq!(recorded(&pool, claim).await, (0, 1), "CALIBRATION");
    assert_eq!(due(&pool).await, vec![claim]);
    minutes_pass(&pool, HOUR + 1).await;
    let (outcome, asked) = sweep_without(&pool, &[claim], &[], true, 50).await;
    outcome.expect("the calls work");
    assert_eq!(asked.concat().len(), 32, "{asked:?}");
    assert_eq!(recorded(&pool, claim).await, (32, 1));
    assert!(due(&pool).await.is_empty());
}

/// Pairs parked by trouble that lasted for hours are asked about again after a
/// week, although `--recent` had finished their claim and it is older than the
/// window. A claim scanned since is left alone, whatever the note says.
#[sqlx::test(migrations = "../../migrations")]
async fn a_parked_pair_is_asked_about_again_after_a_week(pool: PgPool) {
    let [claim, _] = a_claim_with_many_matches(&pool, 32).await;
    let mut runs = 0;
    while !due(&pool).await.is_empty() {
        runs += 1;
        assert!(runs < 10);
        let seeds = due(&pool).await;
        let (outcome, _) = sweep_without(&pool, &seeds, &[claim], true, 50).await;
        if let Err(e) = outcome {
            assert!(e.is::<NoUsableVerdict>(), "{e}");
        }
        minutes_pass(&pool, HOUR + 1).await;
    }
    assert_eq!(recorded(&pool, claim).await, (0, 1), "all 32 are parked");

    minutes_pass(&pool, 6 * 24 * HOUR).await;
    assert!(due(&pool).await.is_empty());
    minutes_pass(&pool, 24 * HOUR).await;
    assert!(due(&pool).await.contains(&claim));
    let by_default = select_due_seeds(&pool, 200).await.expect("select");
    assert!(by_default.contains(&claim));

    sqlx::query("UPDATE claims SET last_match_scan_at = now()")
        .execute(&pool)
        .await
        .expect("scanned");
    assert!(due(&pool).await.is_empty(), "scanned, the notes remain");
    minutes_pass(&pool, 7 * 24 * HOUR + 1).await;

    // Its matches are due as well. As seeds they would bring pairs of their own.
    assert!(due(&pool).await.contains(&claim));
    let (outcome, asked) = sweep_without(&pool, &[claim], &[], true, 50).await;
    outcome.expect("the calls work");
    assert_eq!(asked.concat().len(), 32, "{asked:?}");
    assert_eq!(recorded(&pool, claim).await, (32, 1));
    minutes_pass(&pool, 8 * 24 * HOUR).await;
    assert!(due(&pool).await.is_empty(), "no note is left");
}

/// One pair whose call always fails, in a batch with others: they get their
/// verdicts, in one run or in as many as a low cap takes. The pair is reported,
/// gets no verdict, and its seed stays due until the pair is parked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_whose_call_fails_leaves_the_others_their_verdicts(pool: PgPool) {
    let [claim, ordinary] = a_claim_with_many_matches(&pool, 12).await;
    let failing: Uuid = sqlx::query_scalar(
        "SELECT id FROM claims WHERE properties->>'paper_doi' LIKE '10.1/0-%' AND id <> $1 \
         ORDER BY id LIMIT 1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("a match");
    let seeds = [claim, ordinary];
    for (cap, most) in [(5, 12), (50, 1)] {
        reset(&pool, &seeds).await;
        for _ in 0..most {
            let (outcome, _) = sweep_without(&pool, &seeds, &[failing], true, cap).await;
            if let Err(e) = &outcome {
                assert!(e.is::<NoUsableVerdict>(), "{e}");
            }
            if recorded(&pool, failing).await == (0, 12) {
                break;
            }
        }
        assert_eq!(recorded(&pool, failing).await, (0, 12), "cap {cap}");
    }
    assert_eq!(due(&pool).await, vec![claim]);

    minutes_pass(&pool, HOUR + 1).await;
    let (outcome, asked) = sweep_without(&pool, &[claim], &[failing], true, 50).await;
    let report = outcome.expect("the model works, and stored verdicts were used");
    assert_eq!(
        asked.concat(),
        report.failed_pairs,
        "only that pair is asked"
    );
    assert_eq!(report.failed_pairs.len(), 1, "{report:?}");
    assert_eq!(report.skipped_no_verdict, 1, "{report:?}");
    assert_eq!(due(&pool).await, vec![claim]);
}

/// A claim whose calls all fail costs a run a few calls, however many matches it
/// has, and the claim behind it is finished.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_whose_calls_fail_leaves_room_for_the_next(pool: PgPool) {
    let [failing, _] = a_claim_with_many_matches(&pool, 12).await;
    let seeds = due(&pool).await;
    let (outcome, asked) = sweep_without(&pool, &seeds, &[failing], true, 50).await;
    let report = outcome.expect("the ordinary claim has its verdict");
    assert_eq!((report.staged, report.failed_pairs.len()), (1, 12));
    assert!(report.model_calls <= 15, "{report:?} {asked:?}");
    assert_eq!(recorded(&pool, failing).await, (0, 1));
    assert_eq!(due(&pool).await, vec![failing]);
}

/// The parts of a batch whose call failed wait until every other batch had its
/// turn, so a run that reaches its cap in between has asked about the claim
/// behind them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_waiting_batch_goes_before_the_parts_of_a_failed_one(pool: PgPool) {
    let [failing, ordinary] = a_claim_with_many_matches(&pool, 10).await;
    let (outcome, asked) = sweep_without(&pool, &[failing, ordinary], &[failing], true, 5).await;
    let report = outcome.expect("the ordinary claim has its verdict");
    let sizes: Vec<usize> = asked.iter().map(Vec::len).collect();
    assert_eq!(sizes[..2], [10, 1], "{sizes:?}");
    assert_eq!(report.staged, 1, "{report:?}");
    assert!(!report.unasked_pairs.is_empty(), "CALIBRATION: {report:?}");
    assert_eq!(due(&pool).await, vec![failing]);
}

/// A claim along `axis`, from its own source: it matches the others along that
/// axis and no other.
async fn a_claim_along(pool: &PgPool, axis: usize, minutes_old: usize, stamped: bool) -> Uuid {
    let agent = insert_agent(pool).await;
    let id = insert_claim(
        pool,
        Claim {
            paper_doi: &format!("10.1/{agent}"),
            stamped,
            age: &format!("{minutes_old} minutes"),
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
    id
}

/// More recent claims than one run takes, all matching one claim whose calls
/// always fail, do not keep a newer claim from its turn: the timer's own
/// selection reaches it while they wait for the hour to pass, and every claim is
/// finished in the end.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_beside_a_failing_one_do_not_keep_the_others_waiting(pool: PgPool) {
    let failing = a_claim_along(&pool, 0, 60, true).await;
    for n in 0..30 {
        a_claim_along(&pool, 0, 59 - n, false).await;
    }
    a_claim_along(&pool, 1, 60, true).await;
    let good = a_claim_along(&pool, 1, 1, false).await;

    let eligibility = served_config().eligibility;
    let mut good_after = None;
    let mut runs = 0;
    while !due(&pool).await.is_empty() && runs < 12 {
        runs += 1;
        let seeds = select_recent_seeds(&pool, DAY, 25, &eligibility)
            .await
            .expect("select");
        let (outcome, _) = sweep_without(&pool, &seeds, &[failing], true, 50).await;
        if let Err(e) = outcome {
            assert!(e.is::<NoUsableVerdict>(), "{e}");
        }
        if good_after.is_none() && !due(&pool).await.contains(&good) {
            good_after = Some(runs);
        }
        if good_after.is_some() {
            minutes_pass(&pool, HOUR + 1).await;
        }
    }
    assert!(good_after.is_some_and(|n| n <= 8), "{good_after:?}");
    assert!(due(&pool).await.is_empty(), "still due after {runs} runs");
}

/// Sweeps the due claims once an hour until none is left, at most 40 times: the
/// number of runs, and of those that do not exit 0.
async fn sweep_until_done(pool: &PgPool, failing: Uuid, cap: usize) -> (usize, usize) {
    let (mut runs, mut not_zero) = (0, 0);
    loop {
        let seeds = due(pool).await;
        if seeds.is_empty() || runs == 40 {
            return (runs, not_zero);
        }
        runs += 1;
        let (outcome, _) = sweep_without(pool, &seeds, &[failing], true, cap).await;
        let fine = outcome.is_ok_and(|report| report.attention().is_empty());
        not_zero += usize::from(!fine);
        minutes_pass(pool, HOUR + 1).await;
    }
}

/// From a cap of 20 up, the smallest that the timer's unit file allows, a pair
/// or a claim whose calls always fail holds the claims behind it back for no more
/// than four runs, and no more than three of them need attention. After that
/// nothing is due and nothing more is reported.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failing_pair_needs_attention_three_times_at_most(pool: PgPool) {
    // As many matches as `[matcher.fan_out] max_per_claim`.
    for (axis, peers, the_claim_fails) in [(0, 1, false), (10, 32, false), (20, 32, true)] {
        let mut seeds = Vec::new();
        let mut failing = Uuid::nil();
        for (n, peers) in [peers, 1, 1, 1].into_iter().enumerate() {
            let seed = a_claim_along(&pool, axis + n, 50 - n, false).await;
            for _ in 0..peers {
                let peer = a_claim_along(&pool, axis + n, 60, true).await;
                if n == 0 {
                    failing = if the_claim_fails { seed } else { peer };
                }
            }
            seeds.push(seed);
        }
        for cap in [20, 50] {
            reset(&pool, &seeds).await;
            let (runs, not_zero) = sweep_until_done(&pool, failing, cap).await;
            let case = format!("{peers} matches, {the_claim_fails}, cap {cap}");
            // A verdict on another of its pairs finishes a seed one run sooner.
            let most = if peers > 1 && !the_claim_fails { 3 } else { 4 };
            assert!(runs <= most, "{case}: {runs} runs");
            assert!((1..=3).contains(&not_zero), "{case}: {not_zero} of {runs}");
        }
    }
}

/// A claim the model always declines costs a run a few calls, however many
/// matches it has, and the claim behind it is reached in the same run. The
/// parts of a declined batch come before the next batch.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declined_claim_leaves_room_for_the_next(pool: PgPool) {
    let [refused, ordinary] = a_claim_with_many_matches(&pool, 12).await;
    let seeds = due(&pool).await;
    assert_eq!(seeds, vec![refused, ordinary], "CALIBRATION: in this order");
    let (outcome, asked) = sweep_refusing(&pool, &seeds, &[refused], 10).await;
    let report = outcome.expect("the ordinary claim has its verdict");
    let sizes: Vec<usize> = asked.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![10, 5, 2, 1, 1, 3, 1, 1]);
    assert_eq!(
        report.model_calls, 10,
        "with the control question and the one about the claim"
    );
    assert_eq!(
        (report.staged, report.given_up_pairs.len()),
        (1, 12),
        "{report:?}"
    );
    assert!(report.unasked_pairs.is_empty(), "{report:?}");
    assert_eq!(due(&pool).await, vec![refused]);

    let (outcome, asked) = sweep_refusing(&pool, &[refused], &[refused], 10).await;
    let report = outcome.expect("nothing is left to ask");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(report.declined_before, 12, "{report:?}");
    assert!(due(&pool).await.is_empty());
}

/// Every run makes progress, whatever its cap: also at one call a run, which
/// leaves none for a question about the claim itself, a declined claim is
/// finished pair by pair, and the claim behind it is reached.
#[sqlx::test(migrations = "../../migrations")]
async fn every_run_makes_progress_at_any_cap(pool: PgPool) {
    let [refused, ordinary] = a_claim_with_many_matches(&pool, 12).await;
    for cap in 1..=4 {
        sqlx::query("DELETE FROM match_candidates")
            .execute(&pool)
            .await
            .expect("reset");
        sqlx::query("UPDATE claims SET last_match_scan_at = NULL WHERE id = ANY($1)")
            .bind(vec![refused, ordinary])
            .execute(&pool)
            .await
            .expect("reset");
        let mut runs = 0;
        loop {
            let seeds = due(&pool).await;
            if seeds.is_empty() {
                break;
            }
            runs += 1;
            let most = if cap == 1 { 13 } else { 5 };
            assert!(runs <= most, "cap {cap}: {seeds:?} still due");
            let (outcome, _) = sweep_refusing(&pool, &seeds, &[refused], cap).await;
            if let Err(e) = outcome {
                assert!(e.is::<NoUsableVerdict>(), "{e}");
                assert_eq!(due(&pool).await, seeds, "a failed run stamps nothing");
            }
        }
    }
}

/// A claim whose matches the model declines is still asked about beside every
/// other match, however many were declined and in whatever run.
#[sqlx::test(migrations = "../../migrations")]
async fn declined_matches_do_not_stop_their_claim(pool: PgPool) {
    let [claim, _] = a_claim_with_many_matches(&pool, 7).await;
    let mut declined: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims WHERE properties->>'paper_doi' LIKE '10.1/0-%' AND id <> $1",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("matches");
    let ordinary = declined.pop().expect("a match");
    assert_eq!(declined.len(), 6);
    let verdict = || async {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT verifier_verdict FROM match_candidates WHERE claim_a = $1 AND claim_b = $2",
        )
        .bind(claim.min(ordinary))
        .bind(claim.max(ordinary))
        .fetch_optional(&pool)
        .await
        .expect("candidate")
        .flatten()
    };
    let contradicts = Some("contradicts".to_string());

    // All at once, in one run or in as many as a low cap takes.
    for (cap, most) in [(100, 1), (3, 7), (2, 7), (1, 7)] {
        sqlx::query("DELETE FROM match_candidates")
            .execute(&pool)
            .await
            .expect("reset");
        for _ in 0..most {
            let (outcome, _) = sweep_refusing(&pool, &[claim], &declined, cap).await;
            if verdict().await.is_some() {
                outcome.expect("a verdict is a result");
                break;
            }
        }
        assert_eq!(verdict().await, contradicts, "cap {cap}");
        assert!(
            !due(&pool).await.contains(&claim),
            "its verdict finishes the claim, the declined matches beside it or not"
        );
    }

    // The ordinary match comes later, when the others are noted.
    sqlx::query("DELETE FROM match_candidates")
        .execute(&pool)
        .await
        .expect("reset");
    let embedding = "UPDATE claims SET embedding = \
        (SELECT embedding FROM claims WHERE id = $2) WHERE id = $1";
    let place = |of: Uuid| {
        sqlx::query(embedding)
            .bind(ordinary)
            .bind(of)
            .execute(&pool)
    };
    place(Uuid::nil()).await.expect("no embedding");
    let (outcome, asked) = sweep_refusing(&pool, &[claim], &declined, 100).await;
    assert!(outcome.expect_err("no verdict").is::<NoUsableVerdict>());
    let alone = asked.iter().filter(|batch| batch.len() == 1).count();
    assert_eq!(alone, 6, "each declined match was asked about: {asked:?}");
    place(claim).await.expect("embedding");
    let (outcome, asked) = sweep_refusing(&pool, &[claim], &declined, 100).await;
    let report = outcome.expect("the ordinary match has its verdict");
    assert_eq!(report.declined_before, 6, "{report:?}");
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(verdict().await, contradicts);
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
    let calls = Arc::<std::sync::atomic::AtomicUsize>::default();
    let report = sweep_seeds(
        &pool,
        &mut session,
        &seeds,
        SweepInputs {
            cfg: mid_band_config(),
            verifier: Box::new(PartlyFailingVerifier {
                silent_on: unanswered,
                calls: Arc::clone(&calls),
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
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the pair without an answer is asked about once more, alone"
    );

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
