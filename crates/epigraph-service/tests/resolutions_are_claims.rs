//! A resolution is a claim, and resolving again challenges the earlier one
//! (migration 471, `epigraph_service::resolutions`; backlog 915dc064).
//!
//! Every act runs on the application role through a stamped transaction, as in
//! production; the superuser pool only seeds and reads back.

use std::collections::BTreeSet;
use std::sync::Arc;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    ChallengeRepository, DbError, ResolutionRepository, ResolutionSubject, ResolutionView,
    ScopedPool, SessionGucMode,
};
use epigraph_service::resolutions::{resolve, set_challenge_status, Decision, Resolved};
use sqlx::{Executor, PgPool};
use tokio::sync::Barrier;
use uuid::Uuid;

#[path = "../../epigraph-db/tests/viewer_fixture.rs"]
mod fixture;

const APP: &str = "epigraph_app";

/// Two writers of one team and a person outside it.
struct World {
    pool: PgPool,
    app: ScopedPool,
    alice: Uuid,
    bob: Uuid,
    team: Uuid,
    stranger: Uuid,
}

async fn world(pool: PgPool) -> World {
    let (alice, _) = fixture::seed_human_operator(&pool, "rac-alice").await;
    let (bob, _) = fixture::seed_human_operator(&pool, "rac-bob").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "rac-stranger").await;
    let team = fixture::verb_team_group(&pool, "rac-team", alice).await;
    fixture::verb_team_group_add(&pool, team, bob, "writer").await;
    let app = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Transaction,
        APP,
    )
    .await
    .expect("application-role pool");
    let filtered: bool = sqlx::query_scalar(
        "SELECT NOT (rolsuper OR rolbypassrls) FROM pg_roles WHERE rolname = $1",
    )
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("role");
    assert!(filtered, "CALIBRATION: row-level security binds the role");
    World {
        pool,
        app,
        alice,
        bob,
        team,
        stranger,
    }
}

impl World {
    async fn viewer(&self, agent: Uuid) -> Viewer {
        Viewer::resolve(&self.pool, agent).await.expect("viewer")
    }

    /// A public claim the team owns.
    async fn public(&self, content: &str) -> Uuid {
        let id = fixture::seed_public_claim(&self.pool, self.alice, content).await;
        self.home(&[id], self.team, "public").await.expect("own it");
        id
    }

    async fn private(&self, group: Uuid, content: &str) -> Uuid {
        fixture::seed_group_claim(&self.pool, self.alice, group, content).await
    }

    /// Move `claims` in one statement, as the superuser.
    async fn home(
        &self,
        claims: &[Uuid],
        group: Uuid,
        visibility: &str,
    ) -> Result<u64, sqlx::Error> {
        sqlx::query("UPDATE claims SET owner_group_id = $2, visibility = $3 WHERE id = ANY ($1)")
            .bind(claims)
            .bind(group)
            .bind(visibility)
            .execute(&self.pool)
            .await
            .map(|r| r.rows_affected())
    }

    /// A pending challenge by the outsider, filed on the application role.
    async fn challenge(&self, by: Uuid, claim: Uuid) -> Uuid {
        let v = self.viewer(by).await;
        let mut tx = self.app.begin_as(&v).await.expect("begin");
        let id = ChallengeRepository::create(
            &mut *tx,
            claim,
            Some(by),
            "factual_error",
            "the cited figure contradicts its source",
        )
        .await
        .expect("a reader files a challenge");
        tx.commit().await.expect("commit");
        id
    }

    async fn act(
        &self,
        by: Uuid,
        subject: ResolutionSubject,
        verdict: &str,
        words: &str,
    ) -> Result<Resolved, DbError> {
        let v = self.viewer(by).await;
        let mut tx = self.app.begin_as(&v).await?;
        let done = resolve(&mut tx, &v, None, by, subject, says(verdict, words)).await?;
        tx.commit().await?;
        Ok(done)
    }

    async fn settle(&self, by: Uuid, challenge: Uuid, verdict: &str) -> Resolved {
        self.act(
            by,
            ResolutionSubject::Challenge(challenge),
            verdict,
            "because",
        )
        .await
        .expect("a writer of the claim's group settles it")
    }

    async fn state(&self, challenge: Uuid) -> String {
        sqlx::query_scalar("SELECT state::text FROM challenges WHERE id = $1")
            .bind(challenge)
            .fetch_one(&self.pool)
            .await
            .expect("state")
    }

    async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&self.pool)
            .await
            .unwrap_or_else(|e| panic!("count {table}: {e}"))
    }

    /// Claims, challenges and resolution records: what an act may add.
    async fn sizes(&self) -> (i64, i64, i64) {
        (
            self.count("claims").await,
            self.count("challenges").await,
            self.count("claim_resolutions").await,
        )
    }

    async fn about(&self, reader: Uuid, claim: Uuid) -> Vec<ResolutionView> {
        let v = self.viewer(reader).await;
        let mut read = self.app.read_as(&v).await.expect("read");
        let out = ResolutionRepository::for_claim(&mut read, &v, claim)
            .await
            .expect("for_claim");
        read.commit().await.expect("end");
        out
    }

    /// `(in force, disputed)` of one resolution, as `reader` is shown it.
    async fn standing(&self, reader: Uuid, resolution: Uuid) -> (bool, bool) {
        let all = self.about(reader, resolution).await;
        let v = all
            .iter()
            .find(|r| r.resolution_claim_id == resolution)
            .expect("the resolution is shown");
        (v.in_force, v.disputed)
    }

    async fn tenancy(&self, claim: Uuid) -> (Uuid, String) {
        sqlx::query_as("SELECT owner_group_id, visibility::text FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("tenancy")
    }
}

fn says<'a>(verdict: &'a str, words: &'a str) -> Decision<'a> {
    Decision {
        verdict,
        reasoning: Some(words),
        evidence: None,
        details: None,
    }
}

/// The resolution that was in force, which `r` challenges.
fn earlier(r: &Resolved) -> Option<Uuid> {
    r.challenges_resolution_ids.first().copied()
}

/// The challenge `r` filed on it.
fn dispute(r: &Resolved) -> Uuid {
    r.filed_challenge_ids[0]
}

const fn conflict(a: Uuid, b: Uuid, winner: Uuid) -> ResolutionSubject {
    ResolutionSubject::Conflict { a, b, winner }
}

fn refusal(r: Result<Resolved, DbError>) -> String {
    match r.expect_err("refused") {
        DbError::QueryFailed { source } => source
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()))
            .unwrap_or_else(|| source.to_string()),
        e @ DbError::Refused { .. } => e.to_string(),
        e => panic!("not a refusal by the database: {e:?}"),
    }
}

// ---- one act, one claim ---------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn settling_a_challenge_writes_one_claim_by_the_resolver_with_evidence_and_reasons(
    pool: PgPool,
) {
    let w = world(pool).await;
    let claim = w.public("the melting point is 40 C").await;
    let ch = w.challenge(w.stranger, claim).await;
    let before = w.sizes().await;
    let signer = AgentSigner::generate();
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(w.bob)
        .bind(signer.public_key().to_vec())
        .execute(&w.pool)
        .await
        .expect("register the signer's key");

    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let done = resolve(
        &mut tx,
        &v,
        Some(EdgeSigningKey {
            signer: &signer,
            signer_id: w.bob,
        }),
        w.bob,
        ResolutionSubject::Challenge(ch),
        Decision {
            verdict: "accepted",
            reasoning: Some("the handbook says 41 C"),
            evidence: Some("CRC handbook, table 4"),
            details: None,
        },
    )
    .await
    .expect("a team writer settles it");
    tx.commit().await.expect("commit");

    assert_eq!(done.decided_challenge_id, ch);
    assert_eq!(
        (&done.challenges_resolution_ids, &done.filed_challenge_ids),
        (&vec![], &vec![])
    );
    let after = w.sizes().await;
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.2 - before.2),
        (1, 0, 1),
        "one claim, no challenge, one record"
    );
    assert_eq!(w.state(ch).await, "accepted");

    let id = done.resolution_claim_id;
    let row: (Uuid, String, Vec<String>, f64, bool, Uuid) = sqlx::query_as(
        "SELECT agent_id, content, labels, truth_value, signature IS NOT NULL, trace_id \
           FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("the claim");
    assert_eq!(row.0, w.bob, "the resolver is the author");
    assert!(
        row.1.contains("factual error")
            && row.1.contains("accepted")
            && row.1.contains("the handbook says 41 C"),
        "{}",
        row.1
    );
    assert_eq!(
        row.2.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["resolution", "telemetry"])
    );
    assert!((row.3 - 0.5).abs() < f64::EPSILON);
    assert!(row.4, "signed with the caller's key");
    let evidence: String =
        sqlx::query_scalar("SELECT raw_content FROM evidence WHERE claim_id = $1")
            .bind(id)
            .fetch_one(&w.pool)
            .await
            .expect("one evidence row");
    assert_eq!(evidence, "CRC handbook, table 4");
    let trace: String =
        sqlx::query_scalar("SELECT explanation FROM reasoning_traces WHERE id = $1")
            .bind(row.5)
            .fetch_one(&w.pool)
            .await
            .expect("the trace");
    assert_eq!(trace, "the handbook says 41 C");
    let authored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'AUTHORED'",
    )
    .bind(w.bob)
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("edges");
    assert_eq!(authored, 1);

    // Anyone who reads the claim sees who settled it.
    let shown = w.about(w.stranger, claim).await;
    assert_eq!(shown.len(), 1, "{shown:?}");
    let r = &shown[0];
    assert_eq!(
        (r.resolution_claim_id, r.resolved_by, r.challenge_id),
        (id, w.bob, ch)
    );
    assert_eq!(
        (
            r.subject.as_str(),
            r.verdict.as_str(),
            r.settled_claim_id,
            r.in_force,
            r.disputed
        ),
        ("challenge", "accepted", claim, true, false)
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_failure_after_the_resolution_leaves_nothing(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let before = w.sizes().await;
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    resolve(
        &mut tx,
        &v,
        None,
        w.bob,
        ResolutionSubject::Challenge(ch),
        says("accepted", "x"),
    )
    .await
    .expect("resolves");
    tx.rollback().await.expect("rollback");
    assert_eq!(w.sizes().await, before);
    assert_eq!(w.state(ch).await, "pending");
}

// ---- resolving again ------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn a_second_and_a_third_resolution_challenge_the_first_and_change_nothing_of_it(
    pool: PgPool,
) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await;
    let snapshot = |id: Uuid| {
        let pool = w.pool.clone();
        async move {
            sqlx::query_as::<_, (serde_json::Value, serde_json::Value)>(
                "SELECT to_jsonb(c), to_jsonb(r) FROM claims c \
                   JOIN claim_resolutions r ON r.resolution_claim_id = c.id WHERE c.id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("snapshot")
        }
    };
    let was = snapshot(first.resolution_claim_id).await;
    let row_was: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(ch) FROM challenges ch WHERE id = $1")
            .bind(ch)
            .fetch_one(&w.pool)
            .await
            .expect("challenge row");

    let mut filed = Vec::new();
    let mut competing = vec![first.resolution_claim_id];
    for (by, verdict) in [(w.bob, "rejected"), (w.alice, "rejected")] {
        let before = w.sizes().await;
        let next = w.settle(by, ch, verdict).await;
        let after = w.sizes().await;
        assert_eq!(
            (after.0 - before.0, after.1 - before.1, after.2 - before.2),
            (1, competing.len() as i64, 1),
            "one claim, and one challenge on each it competes with"
        );
        assert_ne!(next.resolution_claim_id, first.resolution_claim_id);
        assert_eq!(
            next.challenges_resolution_ids, competing,
            "the one in force, which is still the first, then the undecided"
        );
        competing.push(next.resolution_claim_id);
        let auto = dispute(&next);
        let row: (Uuid, Option<Uuid>, String) = sqlx::query_as(
            "SELECT claim_id, challenger_id, state::text FROM challenges WHERE id = $1",
        )
        .bind(auto)
        .fetch_one(&w.pool)
        .await
        .expect("auto challenge");
        assert_eq!(
            row,
            (first.resolution_claim_id, Some(by), "pending".to_string())
        );
        // The new claim is its ground, and a reader of the challenge is told.
        let v = w.viewer(w.stranger).await;
        let mut read = w.app.read_as(&v).await.expect("read");
        let ground = ResolutionRepository::for_challenges(&mut read, &v, &[auto])
            .await
            .expect("ground");
        assert_eq!(ground.len(), 1);
        assert_eq!(ground[0].resolution_claim_id, next.resolution_claim_id);
        assert_eq!(ground[0].filed_challenge_ids, next.filed_challenge_ids);
        assert_eq!(
            w.standing(w.stranger, next.resolution_claim_id).await,
            (false, false)
        );
        filed.extend(next.filed_challenge_ids);
    }
    assert_eq!(
        filed.iter().collect::<BTreeSet<_>>().len(),
        3,
        "each a challenge of its own"
    );
    assert_eq!(
        w.standing(w.stranger, first.resolution_claim_id).await,
        (true, true),
        "in force, and shown as disputed"
    );
    assert_eq!(snapshot(first.resolution_claim_id).await, was);
    let row_now: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(ch) FROM challenges ch WHERE id = $1")
            .bind(ch)
            .fetch_one(&w.pool)
            .await
            .expect("challenge row");
    assert_eq!(row_now, row_was, "the first answer is not overwritten");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_same_person_in_the_same_words_twice_makes_two_claims(pool: PgPool) {
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let one = w
        .act(w.bob, conflict(a, b, a), "accepted", "same words")
        .await
        .expect("first");
    let two = w
        .act(w.bob, conflict(a, b, a), "accepted", "same words")
        .await
        .expect("second");
    assert_ne!(one.resolution_claim_id, two.resolution_claim_id);
    assert_eq!(earlier(&two), Some(one.resolution_claim_id));
}

// ---- settling the automatic challenge -------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn settling_the_automatic_challenge_is_one_claim_and_decides_which_stands(pool: PgPool) {
    let w = world(pool).await;
    for (verdict, stands_second, state) in [
        ("accepted", true, "rejected"),
        ("rejected", false, "accepted"),
    ] {
        let claim = w.public(verdict).await;
        let ch = w.challenge(w.stranger, claim).await;
        let first = w.settle(w.alice, ch, "accepted").await;
        let second = w.settle(w.bob, ch, "rejected").await;
        let auto = dispute(&second);
        assert_eq!(w.state(ch).await, "accepted", "until it is settled");

        let before = w.sizes().await;
        let judged = w.settle(w.alice, auto, verdict).await;
        let after = w.sizes().await;
        assert_eq!(
            (after.0 - before.0, after.1 - before.1, after.2 - before.2),
            (1, 0, 1),
            "{verdict}: it ends here: one claim, no new challenge"
        );
        assert_eq!(judged.filed_challenge_ids, Vec::<Uuid>::new());
        assert_eq!(
            w.standing(w.stranger, first.resolution_claim_id).await,
            (!stands_second, false),
            "{verdict}"
        );
        assert_eq!(
            w.standing(w.stranger, second.resolution_claim_id).await,
            (stands_second, false),
            "{verdict}"
        );
        assert_eq!(w.state(ch).await, state, "{verdict}: the row follows");
        assert_eq!(w.state(auto).await, verdict);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawn_automatic_challenge_leaves_the_first_undisputed(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await;
    let second = w.settle(w.bob, ch, "rejected").await;
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    assert!(
        ChallengeRepository::withdraw_as_challenger(&mut tx, &v, dispute(&second))
            .await
            .expect("withdraw")
    );
    tx.commit().await.expect("commit");
    assert_eq!(
        w.standing(w.alice, first.resolution_claim_id).await,
        (true, false)
    );
    assert_eq!(w.state(ch).await, "accepted");
}

/// Re-settling the challenge on a resolution climbs: the answer about the
/// challenge changes which resolution stands, and the bottom row follows.
#[sqlx::test(migrations = "../../migrations")]
async fn an_answer_reversed_two_levels_up_reaches_the_first_challenge(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await;
    let second = w.settle(w.bob, ch, "rejected").await;
    let auto = dispute(&second);
    w.settle(w.alice, auto, "accepted").await;
    assert_eq!(w.state(ch).await, "rejected");
    // Bob's side is contested in turn, and the contest succeeds.
    let again = w.settle(w.alice, auto, "rejected").await;
    assert_eq!(w.state(ch).await, "rejected", "pending changes nothing");
    w.settle(w.bob, dispute(&again), "accepted").await;
    assert_eq!(w.state(auto).await, "rejected");
    assert_eq!(w.state(ch).await, "accepted");
    assert_eq!(
        w.standing(w.bob, first.resolution_claim_id).await,
        (true, false)
    );
}

/// Someone else's challenge on a resolution, accepted, puts it out of force
/// with nothing in its place; the next resolution is then in force at once.
#[sqlx::test(migrations = "../../migrations")]
async fn an_accepted_ordinary_challenge_on_a_resolution_reopens_the_subject(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await;
    let theirs = w.challenge(w.stranger, first.resolution_claim_id).await;
    assert_eq!(
        w.standing(w.stranger, first.resolution_claim_id).await,
        (true, true)
    );
    w.settle(w.bob, theirs, "accepted").await;
    assert_eq!(
        w.standing(w.stranger, first.resolution_claim_id).await,
        (false, false)
    );
    assert_eq!(w.state(ch).await, "under_review");
    let next = w.settle(w.bob, ch, "rejected").await;
    assert_eq!(earlier(&next), None);
    assert_eq!(
        w.standing(w.stranger, next.resolution_claim_id).await,
        (true, false)
    );
    assert_eq!(w.state(ch).await, "rejected");
}

#[sqlx::test(migrations = "../../migrations")]
async fn under_review_writes_no_claim_and_is_refused_after_a_decision(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let v = w.viewer(w.bob).await;
    let mark = || async {
        let mut tx = w.app.begin_as(&v).await?;
        let r =
            set_challenge_status(&mut tx, &v, None, w.bob, ch, says("under_review", "")).await?;
        tx.commit().await?;
        Ok::<_, DbError>(r)
    };
    let before = w.sizes().await;
    assert_eq!(mark().await.expect("marks"), None);
    assert_eq!(w.sizes().await, before);
    assert_eq!(w.state(ch).await, "under_review");
    w.settle(w.bob, ch, "accepted").await;
    let e = mark().await.expect_err("refused").to_string();
    assert!(e.contains("RSV04"), "{e}");
    assert_eq!(w.state(ch).await, "accepted");
}

// ---- concurrency ----------------------------------------------------------

/// Two people settle one pair in opposite ways at the same moment, naming it in
/// opposite orders, each on its own connection. Both succeed; exactly one is
/// first and the other challenges it.
#[sqlx::test(migrations = "../../migrations")]
async fn two_opposite_resolutions_at_once_both_land_and_one_challenges_the_other(pool: PgPool) {
    let w = world(pool).await;
    let mut firsts = BTreeSet::new();
    for round in 0..12 {
        let a = w.public(&format!("a{round}")).await;
        let b = w.public(&format!("b{round}")).await;
        let gate = Arc::new(Barrier::new(2));
        let run = |by: Uuid, subject: ResolutionSubject| {
            let gate = gate.clone();
            let w = &w;
            async move {
                let v = w.viewer(by).await;
                let mut tx = w.app.begin_as(&v).await.expect("begin");
                // Both transactions are open before either resolves.
                gate.wait().await;
                let r = resolve(&mut tx, &v, None, by, subject, says("accepted", "mine")).await;
                let r = r.expect("both succeed");
                tx.commit().await.expect("commit");
                r
            }
        };
        let (x, y) = tokio::join!(
            run(w.alice, conflict(a, b, a)),
            run(w.bob, conflict(b, a, b))
        );
        let (first, second) = if earlier(&x).is_none() {
            firsts.insert("alice");
            (x, y)
        } else {
            firsts.insert("bob");
            (y, x)
        };
        assert_eq!(earlier(&first), None, "round {round}");
        assert_eq!(
            earlier(&second),
            Some(first.resolution_claim_id),
            "round {round}"
        );
        assert_ne!(
            first.decided_challenge_id, second.decided_challenge_id,
            "each losing side has its own"
        );
        assert_eq!(w.state(second.decided_challenge_id).await, "pending");
        let keys: Vec<(String, i32)> = sqlx::query_as(
            "SELECT subject_key, seq FROM claim_resolutions WHERE claim_lo = $1 ORDER BY seq",
        )
        .bind(a.min(b))
        .fetch_all(&w.pool)
        .await
        .expect("records");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].0, keys[1].0, "one subject whatever the order");
        assert_eq!((keys[0].1, keys[1].1), (1, 2));
        assert_eq!(
            w.standing(w.stranger, first.resolution_claim_id).await,
            (true, true)
        );
        assert_eq!(w.state(first.decided_challenge_id).await, "accepted");
    }
    assert!(!firsts.is_empty());
}

/// The second resolver waits for the first to commit, and then sees it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolver_waits_for_the_one_before_it(pool: PgPool) {
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let v = w.viewer(w.alice).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let one = resolve(
        &mut tx,
        &v,
        None,
        w.alice,
        conflict(a, b, a),
        says("accepted", "1"),
    )
    .await
    .expect("first");
    let later = w.act(w.bob, conflict(b, a, b), "accepted", "2");
    tokio::pin!(later);
    tokio::select! {
        r = &mut later => panic!("did not wait: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(700)) => {}
    }
    tx.commit().await.expect("commit");
    let two = later.await.expect("second");
    assert_eq!(earlier(&two), Some(one.resolution_claim_id));
}

/// A resolver whose agent has a large ingest open waits for it BEFORE it locks
/// the claims it resolves: the ingest can still update one of them and commit,
/// and the resolution then goes on. Waiting with those rows locked, each would
/// wait for the other (40P01).
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolver_waits_for_its_own_ingest_holding_no_claims_row(pool: PgPool) {
    use epigraph_db::ClaimRepository;
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let settled = w.public("the settled claim").await;
    let ch = w.challenge(w.stranger, settled).await;
    let texts: Vec<_> = (0..=ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT)
        .map(|n| {
            let text = format!("claim {n} of a large ingest");
            let hash = epigraph_crypto::ContentHasher::hash(text.as_bytes());
            (None, hash.to_vec(), w.bob)
        })
        .collect();
    for (subject, row) in [
        (ResolutionSubject::Challenge(ch), settled),
        (conflict(a, b, a), b),
    ] {
        let mut ingest = w.pool.begin().await.expect("begin");
        let decl = epigraph_core::TenancyDecl::group(w.team);
        ClaimRepository::lock_new_claims(&mut ingest, &texts, decl)
            .await
            .expect("the ingest's locks");

        let act = w.act(w.bob, subject, "accepted", "because");
        let ingest = async {
            let mut waits = false;
            for _ in 0..200 {
                waits = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks \
                      WHERE locktype = 'advisory' AND NOT granted AND objsubid = 2 \
                        AND database = (SELECT oid FROM pg_database \
                                         WHERE datname = current_database()) \
                        AND classid::bigint = \
                            (hashtext('epigraph.claim_dedup_agent')::bigint & 4294967295))",
                )
                .fetch_one(&w.pool)
                .await
                .expect("pg_locks");
                if waits {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(waits, "{subject:?}: the resolver waits for the ingest");
            sqlx::query("UPDATE claims SET updated_at = now() WHERE id = $1")
                .bind(row)
                .execute(&mut *ingest)
                .await
                .expect("the ingest updates the settled claim's row");
            ingest.commit().await.expect("the ingest commits");
        };
        let (done, ()) = tokio::join!(act, ingest);
        done.expect("the resolution goes on once the ingest is done");
    }
}

// ---- the rows say what stands ---------------------------------------------

impl World {
    /// Every challenge row that a resolution answers carries the state, the
    /// resolver and the time of the resolution in force, for a reader of
    /// `challenges` alone.
    async fn rows_agree(&self) {
        let stale: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT ch.id, ch.state::text, a.o_state FROM challenges ch \
              CROSS JOIN LATERAL epigraph_resolution_answer(ch.id) a \
               LEFT JOIN claims c ON c.id = a.o_resolution \
              WHERE ch.state <> 'withdrawn' \
                AND EXISTS (SELECT 1 FROM claim_resolutions r \
                             WHERE r.decided_challenge_id = ch.id \
                                OR ch.id = ANY (r.taken_over_ids)) \
                AND (ch.state::text, ch.resolved_by, ch.resolved_at) \
                    IS DISTINCT FROM (a.o_state, c.agent_id, \
                        CASE WHEN a.o_resolution IS NOT NULL THEN a.o_at END)",
        )
        .fetch_all(&self.pool)
        .await
        .expect("compare the rows with the record");
        assert!(stale.is_empty(), "stale challenge rows: {stale:?}");
    }

    /// A second team that alice writes in too, and carol, who writes only
    /// there.
    async fn second_team(&self) -> (Uuid, Uuid) {
        let (carol, _) = fixture::seed_human_operator(&self.pool, "rac-carol").await;
        let other = fixture::verb_team_group(&self.pool, "rac-other", self.alice).await;
        fixture::verb_team_group_add(&self.pool, other, carol, "writer").await;
        (carol, other)
    }

    /// Move `claims` in one statement, with the declassification key set.
    async fn widen(&self, claims: &[Uuid], group: Uuid) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        (&mut *tx)
            .execute("SET LOCAL epigraph.allow_declassify = 'yes'")
            .await?;
        sqlx::query(
            "UPDATE claims SET owner_group_id = $2, visibility = 'public' WHERE id = ANY ($1)",
        )
        .bind(claims)
        .bind(group)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    async fn views(&self, reader: Uuid, resolution: Uuid) -> Option<ResolutionView> {
        self.about(reader, resolution)
            .await
            .into_iter()
            .find(|v| v.resolution_claim_id == resolution)
    }
}

const PUBLIC: &str = "public";
const GROUP: &str = "group";

/// Turning a conflict round, once its dispute is accepted, tells both sides:
/// the old loser's challenge is rejected and the new loser has one of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversed_conflict_reaches_both_sides(pool: PgPool) {
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let one = w
        .act(w.bob, conflict(a, b, a), "accepted", "x")
        .await
        .expect("a wins");
    let two = w
        .act(w.alice, conflict(b, a, b), "accepted", "y")
        .await
        .expect("b wins");
    let (on_b, on_a) = (one.decided_challenge_id, two.decided_challenge_id);
    let side = |ch: Uuid| {
        let pool = w.pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String, Option<Uuid>, String)>(
                "SELECT claim_id, state::text, resolved_by, explanation FROM challenges \
                  WHERE id = $1",
            )
            .bind(ch)
            .fetch_one(&pool)
            .await
            .expect("row")
        }
    };
    let told = "This claim was not upheld when it was reviewed.".to_string();
    assert_eq!(
        side(on_b).await,
        (b, "accepted".into(), Some(w.bob), told.clone())
    );
    assert_eq!(side(on_a).await, (a, "pending".into(), None, told.clone()));
    w.settle(w.bob, dispute(&two), "accepted").await;
    assert_eq!(
        side(on_b).await,
        (b, "rejected".into(), Some(w.alice), told.clone())
    );
    assert_eq!(
        side(on_a).await,
        (a, "accepted".into(), Some(w.alice), told)
    );
    // Round again, on the same two rows.
    let three = w
        .act(w.bob, conflict(a, b, a), "accepted", "z")
        .await
        .expect("a wins again");
    assert_eq!(three.decided_challenge_id, on_b);
    assert_eq!(w.state(on_b).await, "pending");
    w.settle(w.alice, dispute(&three), "accepted").await;
    assert_eq!(
        (w.state(on_a).await, w.state(on_b).await),
        ("rejected".into(), "accepted".into())
    );
    w.rows_agree().await;
}

/// The readers of a conflict's challenge need not read the other claim, so its
/// details stay with the record of the resolution.
#[sqlx::test(migrations = "../../migrations")]
async fn a_conflicts_challenge_carries_no_details(pool: PgPool) {
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let details = serde_json::json!({ "note": "of the pair" });
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let decision = Decision {
        details: Some(&details),
        ..says("accepted", "x")
    };
    let r = resolve(&mut tx, &v, None, w.bob, conflict(a, b, a), decision)
        .await
        .expect("resolves");
    tx.commit().await.expect("commit");
    let kept: (Option<String>, Option<serde_json::Value>, String) = sqlx::query_as(
        "SELECT r.details ->> 'note', ch.resolution_details, ch.state::text \
           FROM claim_resolutions r JOIN challenges ch ON ch.id = r.decided_challenge_id \
          WHERE r.resolution_claim_id = $1",
    )
    .bind(r.resolution_claim_id)
    .fetch_one(&w.pool)
    .await
    .expect("the record and the row");
    assert_eq!(kept, (Some("of the pair".into()), None, "accepted".into()));
}

/// An accepted answer that is reopened, and one that is answered again, leave
/// no trace of the answer that no longer stands beside the new state.
#[sqlx::test(migrations = "../../migrations")]
async fn the_row_names_the_resolver_whose_answer_stands(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let act = |by: Uuid, verdict: &'static str, note: &'static str| {
        let w = &w;
        async move {
            let details = serde_json::json!({ "note": note });
            let v = w.viewer(by).await;
            let mut tx = w.app.begin_as(&v).await.expect("begin");
            let r = resolve(
                &mut tx,
                &v,
                None,
                by,
                ResolutionSubject::Challenge(ch),
                Decision {
                    details: Some(&details),
                    ..says(verdict, "because")
                },
            )
            .await
            .expect("resolves");
            tx.commit().await.expect("commit");
            r
        }
    };
    let row = || async {
        sqlx::query_as::<_, (String, Option<Uuid>, Option<String>, bool)>(
            "SELECT state::text, resolved_by, resolution_details ->> 'note', \
                    resolved_at IS NOT NULL FROM challenges WHERE id = $1",
        )
        .bind(ch)
        .fetch_one(&w.pool)
        .await
        .expect("row")
    };
    let first = act(w.alice, "accepted", "alice's").await;
    assert_eq!(
        row().await,
        (
            "accepted".into(),
            Some(w.alice),
            Some("alice's".into()),
            true
        )
    );
    // The same verdict by somebody else, upheld by a third act: the row names
    // whose answer it is, not who settled the dispute.
    let second = act(w.bob, "accepted", "bob's").await;
    w.settle(w.alice, dispute(&second), "accepted").await;
    assert_eq!(
        row().await,
        ("accepted".into(), Some(w.bob), Some("bob's".into()), true)
    );
    let theirs = w.challenge(w.stranger, second.resolution_claim_id).await;
    w.settle(w.alice, theirs, "accepted").await;
    assert_eq!(row().await, ("under_review".into(), None, None, false));
    assert!(!w.standing(w.bob, first.resolution_claim_id).await.0);
    w.rows_agree().await;
}

/// Three resolutions, and the second one upheld against the first: the third
/// still competes with it, and wins when its challenge is accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_third_resolution_outlives_the_second_ones_victory(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let r1 = w.settle(w.alice, ch, "accepted").await;
    let r2 = w.settle(w.bob, ch, "rejected").await;
    let r3 = w.settle(w.alice, ch, "accepted").await;
    assert_eq!(
        r3.challenges_resolution_ids,
        vec![r1.resolution_claim_id, r2.resolution_claim_id]
    );
    let shown = w
        .views(w.stranger, r3.resolution_claim_id)
        .await
        .expect("shown");
    assert_eq!(
        (shown.challenges_resolution_ids, shown.filed_challenge_ids),
        (r3.challenges_resolution_ids, r3.filed_challenge_ids.clone())
    );
    w.settle(w.alice, r2.filed_challenge_ids[0], "accepted")
        .await;
    assert_eq!(
        w.standing(w.bob, r2.resolution_claim_id).await,
        (true, true),
        "in force, and disputed by the third"
    );
    assert_eq!(w.state(ch).await, "rejected");
    // A fourth meets the one in force and the undecided third, not the first.
    let r4 = w.settle(w.bob, ch, "rejected").await;
    assert_eq!(
        r4.challenges_resolution_ids,
        vec![r2.resolution_claim_id, r3.resolution_claim_id]
    );
    w.settle(w.bob, r3.filed_challenge_ids[1], "accepted").await;
    assert_eq!(
        w.standing(w.bob, r3.resolution_claim_id).await,
        (true, true),
        "disputed by the fourth"
    );
    assert_eq!(w.state(ch).await, "accepted");
    // One that lost is not competed with again.
    w.settle(w.bob, r4.filed_challenge_ids[1], "rejected").await;
    let r5 = w.settle(w.bob, ch, "rejected").await;
    assert_eq!(r5.challenges_resolution_ids, vec![r3.resolution_claim_id]);
    w.rows_agree().await;
}

// ---- withdrawal, retirement, depth ----------------------------------------

/// The challenge that shows a conflict's answer is not its filer's to take
/// back, reopened or not. One a resolution filed on another is, and what it
/// held open closes.
#[sqlx::test(migrations = "../../migrations")]
async fn withdrawing_a_challenge_keeps_the_record_and_the_rows_in_step(pool: PgPool) {
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let withdraw = |by: Uuid, ch: Uuid| {
        let w = &w;
        async move {
            let v = w.viewer(by).await;
            let mut tx = w.app.begin_as(&v).await.expect("begin");
            let r = ChallengeRepository::withdraw_as_challenger(&mut tx, &v, ch).await;
            if r.is_ok() {
                tx.commit().await.expect("commit");
            }
            r
        }
    };
    let one = w
        .act(w.bob, conflict(a, b, a), "accepted", "x")
        .await
        .expect("first");
    let theirs = w.challenge(w.stranger, one.resolution_claim_id).await;
    w.settle(w.alice, theirs, "accepted").await;
    assert_eq!(w.state(one.decided_challenge_id).await, "under_review");
    let e = withdraw(w.bob, one.decided_challenge_id)
        .await
        .expect_err("refused")
        .to_string();
    assert!(e.contains("RSV09"), "{e}");
    let two = w
        .act(w.alice, conflict(a, b, a), "accepted", "again")
        .await
        .expect("the conflict is still open to a new answer");
    assert_eq!(two.decided_challenge_id, one.decided_challenge_id);
    assert_eq!(w.state(one.decided_challenge_id).await, "accepted");

    let three = w
        .act(w.bob, conflict(a, b, b), "accepted", "other way")
        .await
        .expect("disputes it");
    assert_eq!(w.state(three.decided_challenge_id).await, "pending");
    assert!(withdraw(w.bob, dispute(&three)).await.expect("his own"));
    assert_eq!(
        w.state(three.decided_challenge_id).await,
        "rejected",
        "nothing undecided speaks against that side any more"
    );
    assert_eq!(
        w.standing(w.bob, two.resolution_claim_id).await,
        (true, false)
    );
    w.rows_agree().await;
}

/// No tool retires a resolution claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_is_not_superseded_retracted_or_merged(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let r = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
    let retire = |id: Uuid| {
        sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
            .bind(id)
            .execute(&w.pool)
    };
    let e = retire(r).await.expect_err("refused").to_string();
    assert!(e.contains("RSV08") && e.contains("resolve the same"), "{e}");
    retire(claim).await.expect("CONTROL: another claim");
    assert_eq!(w.standing(w.bob, r).await, (true, false));
}

/// Deep disputes end in a refusal that says what to do, not in an exhausted
/// stack; the first challenge can always be answered afresh.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dispute_about_a_dispute_has_a_floor(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let first = w.challenge(w.stranger, claim).await;
    let mut ch = first;
    let mut depth = 0;
    let e = loop {
        let r = w
            .act(w.alice, ResolutionSubject::Challenge(ch), "rejected", "x")
            .await;
        match r {
            Ok(r) => ch = w.challenge(w.stranger, r.resolution_claim_id).await,
            Err(_) => break refusal(r),
        }
        depth += 1;
        assert!(depth < 40, "no floor");
    };
    assert_eq!(depth, 12);
    assert!(e.contains("RSV03") && e.contains("first challenge"), "{e}");
    let again = w.settle(w.bob, first, "accepted").await;
    assert_eq!(again.challenges_resolution_ids.len(), 1);
    w.rows_agree().await;
}

/// Thirty-two undecided resolutions are the most one act answers to.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pile_of_undecided_resolutions_is_settled_before_it_grows(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let mut last = None;
    for _ in 0..32 {
        last = Some(w.settle(w.alice, ch, "accepted").await);
    }
    let last = last.expect("some");
    assert_eq!(last.challenges_resolution_ids.len(), 31);
    w.settle(w.alice, ch, "accepted").await;
    let more = || w.act(w.bob, ResolutionSubject::Challenge(ch), "rejected", "x");
    let e = refusal(more().await);
    assert!(e.contains("RSV03") && e.contains("undecided"), "{e}");
    for filed in &last.filed_challenge_ids {
        w.settle(w.bob, *filed, "rejected").await;
    }
    // The last one's own challenges are all answered: one fewer is undecided.
    more().await.expect("room again");
}

// ---- two resolutions, or a resolution and a move, at once ------------------

/// A resolver that waits for one claim holds up nobody who resolves another.
#[sqlx::test(migrations = "../../migrations")]
async fn resolutions_about_unrelated_claims_do_not_wait_for_each_other(pool: PgPool) {
    let w = world(pool).await;
    let (c1, c2) = (w.public("c1").await, w.public("c2").await);
    let ch1 = w.challenge(w.stranger, c1).await;
    let ch2 = w.challenge(w.stranger, c2).await;
    let mut hold = w.pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(c1)
        .execute(&mut *hold)
        .await
        .expect("hold c1");
    let one = w.act(w.alice, ResolutionSubject::Challenge(ch1), "accepted", "1");
    tokio::pin!(one);
    tokio::select! {
        r = &mut one => panic!("CALIBRATION: did not wait: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        w.settle(w.bob, ch2, "accepted"),
    )
    .await
    .expect("another claim's resolver does not wait");
    hold.rollback().await.expect("release");
    one.await.expect("then the first goes on");
}

/// A move that commits while a resolver waits is seen by it: the resolution
/// goes where the claim now is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolver_that_waited_for_a_move_writes_where_the_claim_went(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let mut mover = w.pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(claim)
        .execute(&mut *mover)
        .await
        .expect("narrow");
    let act = w.act(w.bob, ResolutionSubject::Challenge(ch), "accepted", "x");
    tokio::pin!(act);
    tokio::select! {
        r = &mut act => panic!("did not wait for the move: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
    }
    mover.commit().await.expect("commit");
    let r = act.await.expect("resolves");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (w.team, GROUP.to_string())
    );
}

/// The other way round: a move waits for a resolution in progress, and takes it
/// along.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_waits_for_a_resolution_and_takes_it_along(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let r = resolve(
        &mut tx,
        &v,
        None,
        w.bob,
        ResolutionSubject::Challenge(ch),
        says("accepted", "x"),
    )
    .await
    .expect("resolves");
    let named = [claim];
    let mover = w.home(&named, w.team, GROUP);
    tokio::pin!(mover);
    tokio::select! {
        r = &mut mover => panic!("the claim moved under a resolution: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
    }
    tx.commit().await.expect("commit");
    mover.await.expect("moves");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (w.team, GROUP.to_string())
    );
}

// ---- what the recorder admits ---------------------------------------------

/// The recorder takes only the caller's own new claim, labelled and placed as
/// the resolution calls for, and only the caller's own new challenges.
#[sqlx::test(migrations = "../../migrations")]
async fn the_recorder_admits_only_what_this_resolution_calls_for(pool: PgPool) {
    let w = world(pool).await;
    let (_, other) = w.second_team().await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await;
    let make = |by: Uuid, owner: Uuid, labels: &'static [&'static str]| {
        let w = &w;
        async move {
            let id = fixture::seed_public_claim(&w.pool, by, &Uuid::new_v4().to_string()).await;
            w.home(&[id], owner, PUBLIC).await.expect("own");
            sqlx::query("UPDATE claims SET labels = $2 WHERE id = $1")
                .bind(id)
                .bind(labels)
                .execute(&w.pool)
                .await
                .expect("label");
            id
        }
    };
    let theirs = w.challenge(w.stranger, first.resolution_claim_id).await;
    let mine = w.challenge(w.bob, first.resolution_claim_id).await;
    let elsewhere = w.challenge(w.bob, claim).await;
    let label: &[&str] = &["resolution"];
    let good = make(w.bob, w.team, label).await;
    let record = |r: Uuid, filed: Vec<Uuid>| {
        let w = &w;
        async move {
            let v = w.viewer(w.bob).await;
            let mut tx = w.app.begin_as(&v).await.expect("begin");
            let done = ResolutionRepository::record(
                &mut tx,
                r,
                ResolutionSubject::Challenge(ch),
                "rejected",
                &filed,
                None,
            )
            .await;
            done.map(|()| tx).map_err(|e| e.to_string())
        }
    };
    for (what, r, filed) in [
        (
            "another person's claim",
            make(w.alice, w.team, label).await,
            vec![mine],
        ),
        (
            "a claim of another group",
            make(w.bob, other, label).await,
            vec![mine],
        ),
        (
            "a claim not labelled",
            make(w.bob, w.team, &[]).await,
            vec![mine],
        ),
        (
            "one already recorded",
            first.resolution_claim_id,
            vec![mine],
        ),
        ("another person's challenge", good, vec![theirs]),
        ("a challenge on another claim", good, vec![elsewhere]),
        ("no challenge", good, vec![]),
        ("one too many", good, vec![mine, elsewhere]),
    ] {
        match record(r, filed).await {
            Ok(_) => panic!("{what} was admitted"),
            Err(e) => assert!(e.contains("RSV05"), "{what}: {e}"),
        }
    }
    let tx = record(good, vec![mine])
        .await
        .expect("CONTROL: what is right");
    tx.commit().await.expect("commit");
    // One challenge serves one resolution.
    let r = make(w.bob, w.team, label).await;
    let mine2 = w.challenge(w.bob, good).await;
    let e = record(r, vec![mine, mine2]).await.expect_err("refused");
    assert!(e.contains("RSV05"), "{e}");
}

/// A challenge withdrawn while the resolver was writing is refused by the
/// recorder too, and what a session cannot read it is told nothing about.
#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawn_challenge_takes_no_answer_and_hidden_ones_no_question(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    sqlx::query("UPDATE challenges SET state = 'withdrawn' WHERE id = $1")
        .bind(ch)
        .execute(&w.pool)
        .await
        .expect("withdraw");
    assert_eq!(
        refusal(
            w.act(w.bob, ResolutionSubject::Challenge(ch), "accepted", "x")
                .await
        ),
        "55000"
    );
    let hidden = w.private(w.team, "hidden").await;
    let ch = w.challenge(w.bob, hidden).await;
    let r = w.settle(w.bob, ch, "accepted").await.resolution_claim_id;
    let asks = |by: Uuid| {
        let w = &w;
        async move {
            let v = w.viewer(by).await;
            let mut tx = w.app.begin_as(&v).await.expect("begin");
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM epigraph_resolution_statuses(ARRAY[$1]::uuid[])",
            )
            .bind(r)
            .fetch_one(&mut *tx)
            .await
            .expect("statuses")
        }
    };
    assert_eq!((asks(w.bob).await, asks(w.stranger).await), (1, 0));
}

/// Settling the dispute about one's own answer is allowed, and shown.
#[sqlx::test(migrations = "../../migrations")]
async fn settling_ones_own_dispute_is_shown(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await;
    let second = w.settle(w.bob, ch, "rejected").await;
    let own = |r: Uuid| {
        let w = &w;
        async move {
            w.views(w.stranger, r)
                .await
                .expect("shown")
                .settled_own_dispute
        }
    };
    assert!(!own(first.resolution_claim_id).await && !own(second.resolution_claim_id).await);
    w.settle(w.bob, dispute(&second), "accepted").await;
    assert!(
        own(second.resolution_claim_id).await,
        "bob upheld his own challenge"
    );
    assert!(!own(first.resolution_claim_id).await);

    let claim = w.public("d").await;
    let ch = w.challenge(w.stranger, claim).await;
    let mine = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
    let on_it = w.challenge(w.stranger, mine).await;
    w.settle(w.alice, on_it, "rejected").await;
    assert!(own(mine).await, "alice turned down a challenge on her own");
}

// ---- authority ------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn only_a_writer_of_the_challenged_claims_group_resolves(pool: PgPool) {
    let w = world(pool).await;
    let open = w.public("open").await;
    let hidden = w.private(w.team, "hidden").await;
    let on_open = w.challenge(w.stranger, open).await;
    let on_hidden = w.challenge(w.bob, hidden).await;
    let before = w.sizes().await;
    let as_stranger = |c| {
        w.act(
            w.stranger,
            ResolutionSubject::Challenge(c),
            "rejected",
            "no",
        )
    };
    assert_eq!(refusal(as_stranger(on_open).await), "42501");
    // Unreadable and missing are one answer.
    assert_eq!(refusal(as_stranger(on_hidden).await), "P0002");
    assert_eq!(refusal(as_stranger(Uuid::new_v4()).await), "P0002");
    let pair = conflict(open, hidden, open);
    assert_eq!(
        refusal(w.act(w.stranger, pair, "accepted", "no").await),
        "P0002"
    );
    assert_eq!(w.sizes().await, before, "no refusal wrote anything");

    // R-14: the owner may answer again; an outsider still may not.
    let first = w.settle(w.bob, on_open, "accepted").await;
    assert_eq!(refusal(as_stranger(on_open).await), "42501");
    let second = w.settle(w.bob, on_open, "rejected").await;
    // R-3 one level up: the challenge on the resolution claim is settled by the
    // group that owns that claim, which is the challenged claim's.
    let auto = dispute(&second);
    assert_eq!(refusal(as_stranger(auto).await), "42501");
    w.settle(w.alice, auto, "rejected").await;
    assert_eq!(
        w.standing(w.stranger, first.resolution_claim_id).await,
        (true, false)
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_cannot_write_the_record_itself(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let done = w.settle(w.bob, ch, "accepted").await;
    let v = w.viewer(w.bob).await;
    for sql in [
        "INSERT INTO claim_resolutions SELECT * FROM claim_resolutions",
        "UPDATE claim_resolutions SET verdict = 'rejected'",
        "DELETE FROM claim_resolutions",
        "SELECT public.epigraph_resolution_project(ARRAY['x'])",
        "SELECT public.epigraph_resolution_subject('x')",
    ] {
        let mut tx = w.app.begin_as(&v).await.expect("begin");
        let e = (&mut *tx).execute(sql).await.expect_err(sql);
        assert_eq!(
            e.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("42501"),
            "{sql}: {e}"
        );
    }
    // Nor hand the recorder a claim of its own making.
    let mine = w.public("not a resolution").await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let e = ResolutionRepository::record(
        &mut tx,
        mine,
        ResolutionSubject::Challenge(ch),
        "rejected",
        &[],
        None,
    )
    .await
    .expect_err("refused")
    .to_string();
    assert!(e.contains("RSV05"), "{e}");
    drop(tx);
    assert_eq!(
        w.standing(w.bob, done.resolution_claim_id).await,
        (true, false)
    );
}

// ---- tenancy --------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_belongs_to_the_settled_claims_team_and_is_no_wider_than_its_claims(
    pool: PgPool,
) {
    let w = world(pool).await;
    let open = w.public("open").await;
    let other_open = w.public("other open").await;
    let hidden = w.private(w.team, "hidden").await;
    let r = w
        .act(w.bob, conflict(open, other_open, open), "accepted", "x")
        .await
        .expect("public pair");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (w.team, "public".to_string()),
        "the team owns it, not the resolver"
    );
    // One of the two is private: the losing claim is public, and its challenge
    // is too, so neither the challenge nor any read tells an outsider of the
    // other claim or of the words.
    let r = w
        .act(
            w.bob,
            conflict(open, hidden, hidden),
            "accepted",
            "secret words",
        )
        .await
        .expect("mixed pair");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (w.team, "group".to_string())
    );
    assert!(w
        .about(w.stranger, open)
        .await
        .iter()
        .all(|v| v.resolution_claim_id != r.resolution_claim_id));
    assert!(w.about(w.stranger, hidden).await.is_empty());
    assert_eq!(w.about(w.bob, hidden).await.len(), 1);
    let seen: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(ch) FROM challenges ch WHERE id = $1")
            .bind(r.decided_challenge_id)
            .fetch_one(&w.pool)
            .await
            .expect("the public challenge");
    assert_eq!(seen["visibility"], "public", "CALIBRATION: {seen}");
    let text = seen.to_string();
    assert!(
        !text.contains("secret words") && !text.contains(&hidden.to_string()),
        "{text}"
    );
}

/// A claim's row, evidence, trace and challenges as one text.
async fn everything_kept_with(pool: &PgPool, claim: Uuid) -> String {
    sqlx::query_scalar(
        "SELECT jsonb_build_array( \
             (SELECT to_jsonb(c) FROM claims c WHERE id = $1), \
             (SELECT jsonb_agg(to_jsonb(e)) FROM evidence e WHERE claim_id = $1), \
             (SELECT jsonb_agg(to_jsonb(t)) FROM reasoning_traces t WHERE claim_id = $1), \
             (SELECT jsonb_agg(to_jsonb(ch)) FROM challenges ch WHERE claim_id = $1))::text",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("text")
}

/// Two claims private in different groups, and a winner whose group the
/// resolver reads but does not write: the resolution goes to the settled
/// claim's own group, in words that name no other claim, and its record is
/// shown only to a reader of both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_conflict_across_groups_is_kept_with_the_settled_claim_and_names_no_other(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let ours = w.private(w.team, "ours").await;
    let theirs = w.private(other, "theirs").await;
    let r = w
        .act(w.alice, conflict(ours, theirs, ours), "accepted", "x")
        .await
        .expect("alice reads both and writes the loser's group");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (other, GROUP.to_string())
    );
    assert_eq!(w.state(r.decided_challenge_id).await, "accepted");
    for claim in [r.resolution_claim_id, theirs] {
        let text = everything_kept_with(&w.pool, claim).await;
        assert!(!text.contains(&ours.to_string()), "{text}");
        assert!(text.contains("This claim was not upheld"), "{text}");
    }
    assert!(
        w.views(carol, r.resolution_claim_id).await.is_none(),
        "carol reads the claim that lost, not the one it lost to"
    );
    assert!(w.views(w.alice, r.resolution_claim_id).await.is_some());
    // Nor in the table itself, whose row names both: carol's group owns it.
    for (reader, rows) in [(w.alice, 1_i64), (carol, 0)] {
        let v = w.viewer(reader).await;
        let mut tx = w.app.begin_as(&v).await.expect("begin");
        let seen: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM claim_resolutions WHERE resolution_claim_id = $1",
        )
        .bind(r.resolution_claim_id)
        .fetch_one(&mut *tx)
        .await
        .expect("a direct read");
        assert_eq!(seen, rows, "the row names a claim carol cannot read");
    }

    // Its words may not name it either, wherever they are.
    let id = ours.to_string();
    let details = serde_json::json!({ "see": id.to_uppercase() });
    for d in [
        says("accepted", &id),
        Decision {
            evidence: Some(&id),
            ..says("accepted", "x")
        },
        Decision {
            details: Some(&details),
            ..says("accepted", "x")
        },
    ] {
        let v = w.viewer(w.alice).await;
        let mut tx = w.app.begin_as(&v).await.expect("begin");
        let e = refusal(resolve(&mut tx, &v, None, w.alice, conflict(ours, theirs, ours), d).await);
        assert!(e.contains("RSV01") && !e.contains(&id), "{e}");
    }

    // Bob reads the other group's claim but does not write there.
    fixture::verb_team_group_add(&w.pool, other, w.bob, "reader").await;
    let open = w.public("open").await;
    let hidden = w.private(other, "hidden").await;
    let r = w
        .act(w.bob, conflict(open, hidden, hidden), "accepted", "y")
        .await
        .expect("bob writes the losing claim's group");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (w.team, GROUP.to_string())
    );
    // Not even when the settled claim is public may it be made public.
    let e = w
        .widen(&[r.resolution_claim_id], w.team)
        .await
        .expect_err("kept to one side")
        .to_string();
    assert!(e.contains("RSV06"), "{e}");
    w.rows_agree().await;
}

/// A writer of a claim's group can always answer the challenge on it, also
/// when that challenge shows a conflict whose other claim it cannot read. The
/// challenge then has a subject of its own, which decides its state from then
/// on; a later resolution by the pair takes another row.
#[sqlx::test(migrations = "../../migrations")]
async fn no_unreadable_decision_locks_a_writer_out_of_its_own_claim(pool: PgPool) {
    let w = world(pool).await;
    let (_, other) = w.second_team().await;
    let (lose, win) = (w.public("lose").await, w.public("win").await);
    w.home(&[win], other, PUBLIC).await.expect("the other's");
    let hidden = w
        .act(w.alice, conflict(lose, win, win), "accepted", "x")
        .await
        .expect("settled while both are public");
    w.home(&[win], other, GROUP).await.expect("win narrows");
    let ch = hidden.decided_challenge_id;
    assert!(w.about(w.bob, lose).await.is_empty(), "CALIBRATION");

    let first = w.settle(w.bob, ch, "rejected").await;
    assert_eq!(first.challenges_resolution_ids, Vec::<Uuid>::new());
    assert_eq!(w.state(ch).await, "rejected");
    assert_eq!(
        w.tenancy(first.resolution_claim_id).await,
        (w.team, PUBLIC.to_string())
    );
    assert_eq!(
        w.standing(w.alice, hidden.resolution_claim_id).await,
        (true, false),
        "the conflict's own answer is neither changed nor challenged"
    );
    let text = everything_kept_with(&w.pool, first.resolution_claim_id).await;
    assert!(!text.contains(&win.to_string()), "{text}");

    // Alice reads everything. By the challenge: its own subject, always.
    let second = w.settle(w.alice, ch, "accepted").await;
    assert_eq!(
        second.challenges_resolution_ids,
        vec![first.resolution_claim_id]
    );
    // By the pair: the conflict, and another row than the one answered apart.
    let third = w
        .act(w.alice, conflict(lose, win, win), "accepted", "again")
        .await
        .expect("by the pair");
    assert_eq!(
        third.challenges_resolution_ids,
        vec![hidden.resolution_claim_id]
    );
    assert_ne!(third.decided_challenge_id, ch);
    w.settle(w.alice, dispute(&third), "accepted").await;
    assert_eq!(w.state(third.decided_challenge_id).await, "accepted");
    assert_eq!(w.state(ch).await, "rejected", "still bob's answer");
    w.rows_agree().await;

    // `under_review` stays refused, whatever the caller can read of it.
    let (lose, win) = (w.public("lose 2").await, w.public("win 2").await);
    let r = w
        .act(w.alice, conflict(lose, win, win), "accepted", "x")
        .await
        .expect("settled");
    w.home(&[win], other, GROUP).await.expect("narrow");
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let e = set_challenge_status(
        &mut tx,
        &v,
        None,
        w.bob,
        r.decided_challenge_id,
        says("under_review", ""),
    )
    .await
    .expect_err("refused")
    .to_string();
    assert!(e.contains("RSV04") && !e.contains(&win.to_string()), "{e}");
}

/// Both claims readable, the conflict's answer in force not: written while one
/// was private, it stays with that group. The caller settles its own side and
/// is told nothing of the other answer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_decided_out_of_sight_is_settled_on_ones_own_side(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let ours = w.public("ours").await;
    let theirs = w.private(other, "theirs").await;
    let unseen = w
        .act(
            carol,
            conflict(ours, theirs, ours),
            "accepted",
            "between us",
        )
        .await
        .expect("carol settles her own group's claim");
    w.widen(&[theirs], other).await.expect("publicized since");
    assert_eq!(
        w.tenancy(unseen.resolution_claim_id).await,
        (other, GROUP.to_string()),
        "written private, it stays private"
    );

    let mine = w
        .act(w.bob, conflict(ours, theirs, theirs), "accepted", "mine")
        .await
        .expect("bob writes the group of the claim he decides against");
    assert_eq!(mine.challenges_resolution_ids, Vec::<Uuid>::new());
    assert_eq!(w.state(mine.decided_challenge_id).await, "accepted");
    assert_eq!(
        w.tenancy(mine.resolution_claim_id).await,
        (w.team, GROUP.to_string())
    );
    assert_eq!(
        w.standing(carol, unseen.resolution_claim_id).await,
        (true, false)
    );
    // The same act again is a dispute with the first, on the same row.
    let again = w
        .act(w.bob, conflict(theirs, ours, theirs), "accepted", "mine")
        .await
        .expect("again");
    assert_eq!(again.decided_challenge_id, mine.decided_challenge_id);
    assert_eq!(
        again.challenges_resolution_ids,
        vec![mine.resolution_claim_id]
    );
    w.rows_agree().await;
}

/// An answer about one claim is put out of force only by somebody who could
/// have given it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dispute_decides_no_more_than_its_judge_could(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let open = w.public("open").await;
    let theirs = w.private(other, "theirs").await;
    let r = w
        .act(w.alice, conflict(open, theirs, theirs), "accepted", "x")
        .await
        .expect("alice writes both groups");
    assert_eq!(
        w.tenancy(r.resolution_claim_id).await,
        (other, GROUP.to_string()),
        "CALIBRATION: carol's group owns the resolution about the team's claim"
    );
    let ch = w.challenge(carol, r.resolution_claim_id).await;
    let before = w.sizes().await;
    let e = refusal(
        w.act(carol, ResolutionSubject::Challenge(ch), "accepted", "no")
            .await,
    );
    assert!(
        e.contains("RSV02: this session cannot give this dispute that answer; nothing was written"),
        "it speaks of no other claim: {e}"
    );
    assert_eq!(w.sizes().await, before);
    assert_eq!(w.state(r.decided_challenge_id).await, "accepted");
    // An answer that changes nothing is hers to give, and alice may take it
    // back, which she could have done at once.
    let no = w.settle(carol, ch, "rejected").await;
    let yes = w.settle(w.alice, ch, "accepted").await;
    assert_eq!(yes.challenges_resolution_ids, vec![no.resolution_claim_id]);
    let auto = dispute(&yes);
    let e = refusal(
        w.act(carol, ResolutionSubject::Challenge(auto), "accepted", "ok")
            .await,
    );
    assert!(e.contains("RSV02"), "two levels up is the same act: {e}");
    w.settle(w.alice, auto, "accepted").await;
    assert_eq!(w.state(r.decided_challenge_id).await, "under_review");
    w.rows_agree().await;
}

/// A public resolution, and the authority to settle a dispute about it, goes
/// with its public claim to a new owner.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_resolution_goes_to_its_claims_new_owner(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.bob, ch, "accepted").await;
    let about_it = w.challenge(w.stranger, first.resolution_claim_id).await;
    let upheld = w.settle(w.bob, about_it, "rejected").await;
    // Not without its claim.
    let e = w
        .home(&[first.resolution_claim_id], other, PUBLIC)
        .await
        .expect_err("it stays with its claim")
        .to_string();
    assert!(e.contains("RSV06"), "{e}");

    w.home(&[claim], other, PUBLIC).await.expect("re-own");
    for r in [&first, &upheld] {
        assert_eq!(
            w.tenancy(r.resolution_claim_id).await,
            (other, PUBLIC.to_string())
        );
    }
    let second = w.settle(carol, ch, "rejected").await;
    assert_eq!(
        refusal(
            w.act(
                w.bob,
                ResolutionSubject::Challenge(dispute(&second)),
                "accepted",
                "no longer ours"
            )
            .await
        ),
        "42501"
    );
    w.settle(carol, dispute(&second), "accepted").await;
    assert_eq!(w.state(ch).await, "rejected");
    w.rows_agree().await;
}

/// A resolution written under a private claim stays private when the claim is
/// published; the claim's new owners can still answer, over one they cannot
/// read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_published_and_handed_over_leaves_the_private_answer_behind(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let claim = w.private(w.team, "c").await;
    let ch = w.challenge(w.bob, claim).await;
    let private = w.settle(w.bob, ch, "accepted").await;
    w.widen(&[claim], other).await.expect("published");
    assert_eq!(
        w.tenancy(private.resolution_claim_id).await,
        (w.team, GROUP.to_string())
    );
    let new = w.settle(carol, ch, "rejected").await;
    assert_eq!(new.challenges_resolution_ids, Vec::<Uuid>::new());
    assert_eq!(w.state(ch).await, "rejected");
    assert_eq!(
        w.standing(carol, new.resolution_claim_id).await,
        (true, false)
    );
    w.rows_agree().await;
}

/// Narrowing a claim and making it public again leaves a public resolution
/// where it was; one a person put private stays private.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_narrowed_only_with_its_claims_is_public_again_with_them(pool: PgPool) {
    let w = world(pool).await;
    let (_, other) = w.second_team().await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let r1 = w
        .act(w.bob, conflict(a, b, a), "accepted", "x")
        .await
        .expect("first")
        .resolution_claim_id;
    let on_r1 = w.challenge(w.stranger, r1).await;
    let r2 = w.settle(w.bob, on_r1, "rejected").await.resolution_claim_id;
    w.home(&[a, b], w.team, GROUP).await.expect("narrow both");
    let written_private = w
        .act(w.bob, conflict(a, b, b), "accepted", "y")
        .await
        .expect("a private one")
        .resolution_claim_id;
    let is = |r: Uuid, owner: Uuid, vis: &'static str| {
        let w = &w;
        async move { assert_eq!(w.tenancy(r).await, (owner, vis.to_string())) }
    };
    w.widen(&[a], w.team).await.expect("one of the two");
    is(r1, w.team, GROUP).await;
    // On the way, through the split and another group.
    w.home(&[a], other, GROUP).await.expect("split");
    w.widen(&[a], w.team).await.expect("a again");
    w.widen(&[b], w.team).await.expect("the other");
    is(r1, w.team, PUBLIC).await;
    is(r2, w.team, PUBLIC).await;
    assert_eq!(w.tenancy(written_private).await.1, GROUP);

    // By hand: narrower than its claims, and then for good.
    w.home(&[r2], w.team, GROUP).await.expect("put private");
    w.home(&[a], w.team, GROUP).await.expect("narrow");
    w.widen(&[a], w.team).await.expect("widen");
    is(r1, w.team, PUBLIC).await;
    is(r2, w.team, GROUP).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_follows_its_claims_when_they_narrow_and_is_never_widened(pool: PgPool) {
    let w = world(pool).await;
    let other = fixture::verb_team_group(&w.pool, "rac-other", w.alice).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let r1 = w
        .act(w.bob, conflict(a, b, a), "accepted", "x")
        .await
        .expect("first")
        .resolution_claim_id;
    let second = w
        .act(w.bob, conflict(a, b, b), "accepted", "y")
        .await
        .expect("second");
    let r2 = second.resolution_claim_id;
    let judged = w
        .settle(w.alice, dispute(&second), "accepted")
        .await
        .resolution_claim_id;
    assert!(!w.about(w.stranger, a).await.is_empty(), "CALIBRATION");

    w.home(&[b], w.team, "group").await.expect("narrow b");
    for r in [r1, r2, judged] {
        assert_eq!(
            w.tenancy(r).await,
            (w.team, "group".to_string()),
            "each resolution, and the one about a resolution, narrowed"
        );
        let mirror: (Uuid, String) = sqlx::query_as(
            "SELECT owner_group_id, visibility::text FROM claim_resolutions \
              WHERE resolution_claim_id = $1",
        )
        .bind(r)
        .fetch_one(&w.pool)
        .await
        .expect("record");
        assert_eq!(mirror, (w.team, "group".to_string()));
    }
    assert!(w.about(w.stranger, a).await.is_empty());

    // Not even by the declassification surface, whose key 070's own guard takes.
    let widen = |claims: Vec<Uuid>| {
        let pool = w.pool.clone();
        let team = w.team;
        async move {
            let mut tx = pool.begin().await.expect("begin");
            (&mut *tx)
                .execute("SET LOCAL epigraph.allow_declassify = 'yes'")
                .await
                .expect("the declassification key");
            sqlx::query(
                "UPDATE claims SET owner_group_id = $2, visibility = 'public' WHERE id = ANY ($1)",
            )
            .bind(claims)
            .bind(team)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        }
    };
    let e = widen(vec![r1])
        .await
        .expect_err("a resolution is not widened past its claims")
        .to_string();
    assert!(e.contains("RSV06"), "{e}");

    // One statement moves the claims and their resolutions together.
    w.home(&[r1, r2, judged, a, b], other, "group")
        .await
        .expect("a whole-group move");
    assert_eq!(w.tenancy(judged).await, (other, "group".to_string()));

    // The claims end private in two groups: only the author keeps the words.
    w.home(&[b], w.team, "group").await.expect("split");
    let bobs: Uuid = sqlx::query_scalar(
        "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
    )
    .bind(w.bob)
    .fetch_one(&w.pool)
    .await
    .expect("personal group");
    assert_eq!(w.tenancy(r1).await, (bobs, "group".to_string()));

    // Made public again, the claims do not take their resolutions with them.
    widen(vec![a, b]).await.expect("publicize");
    assert_eq!(w.tenancy(r1).await.1, "group");
}

// ---- belief and recall ----------------------------------------------------

/// Accepting a challenge moves no belief today, and a resolution claim, an
/// automatic challenge and its settlement move none either.
#[sqlx::test(migrations = "../../migrations")]
async fn no_resolution_moves_belief(pool: PgPool) {
    let w = world(pool).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    sqlx::query(
        "UPDATE claims SET truth_value = 0.8, belief = 0.6, plausibility = 0.9, \
                pignistic_prob = 0.75 WHERE id = ANY ($1)",
    )
    .bind(vec![a, b])
    .execute(&w.pool)
    .await
    .expect("give both a belief");
    let tables = [
        "mass_functions",
        "factors",
        "ds_combined_beliefs",
        "claim_embeddings",
        "jobs",
    ];
    let look = || async {
        let rows: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(c) FROM claims c WHERE id = ANY ($1) ORDER BY id")
                .bind(vec![a, b])
                .fetch_all(&w.pool)
                .await
                .expect("the claims");
        let mut n = Vec::new();
        for t in tables {
            n.push(w.count(t).await);
        }
        (rows, n)
    };
    // CONTROL: what accepting a challenge did before resolutions were claims.
    let on_a = w.challenge(w.stranger, a).await;
    let before = look().await;
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    ChallengeRepository::resolve_as_claim_owner(&mut *tx, on_a, "accepted", None)
        .await
        .expect("the plain act");
    tx.commit().await.expect("commit");
    assert_eq!(look().await, before, "a plain accept moves nothing");

    let one = w
        .act(w.bob, conflict(a, b, a), "accepted", "x")
        .await
        .expect("first");
    let two = w
        .act(w.alice, conflict(a, b, b), "accepted", "y")
        .await
        .expect("second");
    w.settle(w.bob, dispute(&two), "accepted").await;
    assert_eq!(look().await, before, "nor does any resolution");
    // A resolution claim is owed a fold of its own (its evidence edge); no claim
    // it concerns is.
    let owed: Vec<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT claim_id FROM belief_recompute_queue ORDER BY 1")
            .fetch_all(&w.pool)
            .await
            .expect("queue");
    let mut resolutions: Vec<Uuid> =
        sqlx::query_scalar("SELECT resolution_claim_id FROM claim_resolutions ORDER BY 1")
            .fetch_all(&w.pool)
            .await
            .expect("records");
    resolutions.sort_unstable();
    assert_eq!(owed, resolutions);
    let (embedded, weighed): (bool, bool) = sqlx::query_as(
        "SELECT embedding IS NOT NULL, belief IS NOT NULL FROM claims WHERE id = $1",
    )
    .bind(one.resolution_claim_id)
    .fetch_one(&w.pool)
    .await
    .expect("the resolution claim");
    assert_eq!((embedded, weighed), (false, false));
    // Nothing in the graph links it to the claims it concerns.
    let edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = ANY ($1) AND target_id = ANY ($2) \
            OR source_id = ANY ($2) AND target_id = ANY ($1)",
    )
    .bind(vec![one.resolution_claim_id, two.resolution_claim_id])
    .bind(vec![a, b])
    .fetch_one(&w.pool)
    .await
    .expect("edges");
    assert_eq!(edges, 0);
}

// ---- older rows, older binaries, older schemas ----------------------------

/// A challenge settled before 471 has no resolution claim. The next answer is
/// recorded first and keeps what the row said.
#[sqlx::test(migrations = "../../migrations")]
async fn a_challenge_settled_the_old_way_keeps_its_old_answer_on_record(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let v = w.viewer(w.alice).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    ChallengeRepository::resolve_as_claim_owner(&mut *tx, ch, "accepted", None)
        .await
        .expect("a binary older than 471 settles on a database at 471");
    tx.commit().await.expect("commit");
    assert!(
        w.about(w.alice, claim).await.is_empty(),
        "no claim is made up"
    );

    let next = w.settle(w.bob, ch, "rejected").await;
    assert_eq!(earlier(&next), None);
    let prior: serde_json::Value = sqlx::query_scalar(
        "SELECT prior_decision FROM claim_resolutions WHERE resolution_claim_id = $1",
    )
    .bind(next.resolution_claim_id)
    .fetch_one(&w.pool)
    .await
    .expect("record");
    assert_eq!(prior[0]["state"], "accepted");
    assert_eq!(prior[0]["resolved_by"], w.alice.to_string());
    assert_eq!(w.state(ch).await, "rejected");
}

/// A pair settled both ways before 471 shows both claims as losers. The first
/// resolution by the pair takes both rows over: one side loses, the other does
/// not, what they said is kept, and no claim is written in the old resolver's
/// name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_conflict_settled_both_ways_before_471_ends_with_one_loser(pool: PgPool) {
    let w = world(pool).await;
    let (a, b, c) = (
        w.public("a").await,
        w.public("b").await,
        w.public("c").await,
    );
    let old = |on: Uuid, winner: Uuid| {
        let w = &w;
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation, \
                        state, resolved_by, resolved_at, resolution_details) \
                 VALUES ($1, $2, 'contradicting_evidence', 'old', 'accepted', $2, now(), \
                         jsonb_build_object('winner_id', $3::text)) RETURNING id",
            )
            .bind(on)
            .bind(w.alice)
            .bind(winner)
            .fetch_one(&w.pool)
            .await
            .expect("an answer from before 471")
        }
    };
    let (on_a, on_b, unrelated) = (old(a, b).await, old(b, a).await, old(a, c).await);
    let r = w
        .act(w.bob, conflict(a, b, a), "accepted", "x")
        .await
        .expect("resolves");
    assert_eq!(r.decided_challenge_id, on_b, "no second row on that side");
    assert_eq!(
        (w.state(on_b).await, w.state(on_a).await),
        ("accepted".into(), "rejected".into())
    );
    assert_eq!(
        w.state(unrelated).await,
        "accepted",
        "another conflict's answer is left alone"
    );
    let prior: serde_json::Value = sqlx::query_scalar(
        "SELECT prior_decision FROM claim_resolutions WHERE resolution_claim_id = $1",
    )
    .bind(r.resolution_claim_id)
    .fetch_one(&w.pool)
    .await
    .expect("record");
    let kept: BTreeSet<(String, String)> = prior
        .as_array()
        .expect("a list")
        .iter()
        .map(|p| {
            (
                p["challenge_id"].as_str().unwrap_or_default().to_string(),
                p["resolved_by"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let alice = w.alice.to_string();
    assert_eq!(
        kept,
        BTreeSet::from([(on_a.to_string(), alice.clone()), (on_b.to_string(), alice)])
    );
    let authors: Vec<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM claims WHERE 'resolution' = ANY (labels)")
            .fetch_all(&w.pool)
            .await
            .expect("resolution claims");
    assert_eq!(authors, vec![w.bob], "none in alice's name");
    // And round: the other side's old row comes back into use.
    let back = w
        .act(w.alice, conflict(a, b, b), "accepted", "y")
        .await
        .expect("b wins");
    assert_eq!(back.decided_challenge_id, on_a);
    w.settle(w.bob, dispute(&back), "accepted").await;
    assert_eq!(
        (w.state(on_a).await, w.state(on_b).await),
        ("accepted".into(), "rejected".into())
    );
    w.rows_agree().await;
}

/// A binary older than 471 keeps settling, but not over a resolution claim,
/// which would leave the row and the record at odds.
#[sqlx::test(migrations = "../../migrations")]
async fn the_old_way_does_not_overwrite_a_resolution(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    w.settle(w.alice, ch, "accepted").await;
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let e = ChallengeRepository::resolve_as_claim_owner(&mut *tx, ch, "rejected", None)
        .await
        .expect_err("refused");
    let DbError::QueryFailed { source } = &e else {
        panic!("{e:?}")
    };
    assert!(source.to_string().contains("RSV04"), "{source}");
    drop(tx);
    assert_eq!(w.state(ch).await, "accepted");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every function, trigger, table, policy and grant in `public`.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) || ' ' \
                || COALESCE(p.proacl::text, '-') || ' ' || COALESCE(p.proconfig::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'rel ' || c.relname || ' ' || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || tablename || ' ' || policyname FROM pg_policies \
          WHERE schemaname = 'public'",
    )
    .fetch_all(pool)
    .await
    .expect("read the catalog");
    rows.into_iter().collect()
}

/// The undo returns the catalog to what it was, twice over; the new code then
/// refuses to settle anything rather than settle it the old way; 471 applies
/// again.
#[sqlx::test(migrations = "../../migrations")]
async fn below_471_the_new_code_writes_nothing_and_the_undo_is_clean(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let settled = w
        .act(w.alice, conflict(a, b, a), "accepted", "x")
        .await
        .expect("a conflict");
    let with = catalog(&w.pool).await;
    let undo = &repo_file("docs/runbooks/471-undo.sql");
    let mut below = None;
    for run in ["first", "second"] {
        sqlx::raw_sql(undo)
            .execute(&w.pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let now = catalog(&w.pool).await;
        let left: Vec<_> = now.iter().filter(|l| l.contains("resolution")).collect();
        assert!(
            left.iter()
                .all(|l| l.contains("epigraph_resolve") || l.contains("epigraph_challenge")),
            "{run}: left behind {left:?}"
        );
        // It only removes, but for the one body 471 replaced, which is 168's
        // again.
        let new: Vec<_> = now.difference(&with).collect();
        assert_eq!(new.len(), 1, "{run}: {new:?}");
        let body: String = sqlx::query_scalar(
            "SELECT prosrc FROM pg_proc \
              WHERE oid = 'public.epigraph_resolve_challenge(uuid, text, jsonb)'::regprocedure",
        )
        .fetch_one(&w.pool)
        .await
        .expect("body");
        assert!(
            repo_file("migrations/168_outsider_owned_challenges.sql").contains(&body),
            "{run}: {body}"
        );
        let winner: Option<String> = sqlx::query_scalar(
            "SELECT resolution_details ->> 'winner_id' FROM challenges WHERE id = $1",
        )
        .bind(settled.decided_challenge_id)
        .fetch_one(&w.pool)
        .await
        .expect("details");
        assert_eq!(winner, Some(a.to_string()), "{run}: where 168 reads it");
        assert!(below.is_none_or(|b: BTreeSet<String>| b == now));
        below = Some(now);
    }
    let before = (w.count("claims").await, w.count("challenges").await);
    let e = refusal(
        w.act(w.bob, ResolutionSubject::Challenge(ch), "accepted", "x")
            .await,
    );
    assert_eq!(e, "42883", "no such function");
    assert_eq!(
        (w.count("claims").await, w.count("challenges").await),
        before
    );
    assert_eq!(w.state(ch).await, "pending");

    let mut tx = w.pool.begin().await.expect("begin");
    sqlx::raw_sql(&repo_file("migrations/471_resolutions_are_claims.sql"))
        .execute(&mut *tx)
        .await
        .expect("471 re-applies after its undo");
    // 564 re-states one of 471's bodies.
    sqlx::raw_sql(&repo_file("migrations/564_blanked_resolution_labels.sql"))
        .execute(&mut *tx)
        .await
        .expect("564 re-applies after 471");
    tx.commit().await.expect("commit");
    assert_eq!(catalog(&w.pool).await, with);
    w.settle(w.bob, ch, "accepted").await;
}

// ---- a claim the session cannot read --------------------------------------

/// The refusal code and detail of a direct call to `epigraph_resolution_begin`
/// on a challenge, or the `(kind, other side)` it answers.
async fn begins(
    w: &World,
    by: Uuid,
    challenge: Uuid,
) -> Result<(String, Option<Uuid>), (String, String)> {
    let v = w.viewer(by).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    sqlx::query_as(
        "SELECT o_kind, o_hi \
           FROM public.epigraph_resolution_begin($1, NULL, NULL, NULL, 'accepted')",
    )
    .bind(challenge)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        let e = e.as_database_error().expect("a refusal by the database");
        let detail = e
            .downcast_ref::<sqlx::postgres::PgDatabaseError>()
            .detail()
            .unwrap_or_default();
        (e.code().unwrap_or_default().to_string(), detail.to_string())
    })
}

/// `begin` itself refuses a reader who does not write the claim's group, before
/// any claim is written.
#[sqlx::test(migrations = "../../migrations")]
async fn begin_refuses_a_reader_who_does_not_write_the_group(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let (code, detail) = begins(&w, w.stranger, ch).await.expect_err("a reader only");
    assert_eq!(code, "42501");
    assert!(detail.contains("CR03"), "{detail}");
    begins(&w, w.bob, ch).await.expect("CONTROL: a writer");
}

/// `begin` tells a session nothing of the other claim of a conflict when it
/// cannot read that claim: the challenge is then a subject of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn begin_names_no_claim_the_session_cannot_read(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let ours = w.private(w.team, "ours").await;
    let theirs = w.private(other, "theirs").await;
    let r = w
        .act(w.alice, conflict(ours, theirs, ours), "accepted", "x")
        .await
        .expect("alice reads both");
    let ch = r.decided_challenge_id;
    assert_eq!(
        begins(&w, carol, ch).await.expect("her own claim"),
        ("challenge".to_string(), None)
    );
    assert_eq!(
        begins(&w, w.alice, ch).await.expect("CONTROL").0,
        "conflict",
        "a reader of both settles the conflict"
    );
}

/// `begin` holds the claims it returns an answer about, also one that moved
/// while it waited: the place it names is still right when the resolution is
/// written.
#[sqlx::test(migrations = "../../migrations")]
async fn begin_holds_a_claim_that_moved_while_it_waited(pool: PgPool) {
    let w = world(pool).await;
    let bob = w.viewer(w.bob).await;
    for round in 0..6 {
        let a = w.public(&format!("a{round}")).await;
        let b = w.public(&format!("b{round}")).await;
        let challenge = w.challenge(w.stranger, a).await;
        let subject = if round % 2 == 0 {
            ResolutionSubject::Challenge(challenge)
        } else {
            conflict(a, b, b)
        };
        let mut mover = w.pool.begin().await.expect("begin");
        sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
            .bind(a)
            .execute(&mut *mover)
            .await
            .expect("narrow");
        let mut tx = w.app.begin_as(&bob).await.expect("begin");
        let plan = {
            let begin = ResolutionRepository::begin(&mut tx, subject, "accepted");
            tokio::pin!(begin);
            tokio::select! {
                r = &mut begin => panic!("round {round}: did not wait: {r:?}"),
                () = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
            }
            mover.commit().await.expect("commit");
            begin.await.expect("a writer of the group")
        };
        assert_eq!(
            (plan.owner_group_id, plan.visibility.as_str()),
            (w.team, GROUP)
        );
        let e = sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(a)
            .execute(&w.pool)
            .await
            .expect_err("the claim is held");
        let code = e.as_database_error().and_then(|d| d.code());
        assert_eq!(code.as_deref(), Some("55P03"), "round {round}: {e}");
        tx.rollback().await.expect("release");
    }
}

/// `begin` asks again, after its wait, which claims the session can read: the
/// other claim of a conflict may have left its sight meanwhile.
#[sqlx::test(migrations = "../../migrations")]
async fn begin_asks_again_what_the_session_can_read_after_a_wait(pool: PgPool) {
    let w = world(pool).await;
    let (_, other) = w.second_team().await;
    let a = w.public("a").await;
    let b = w.public("b").await;
    let bob = w.viewer(w.bob).await;
    let mut mover = w.pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(b)
        .bind(other)
        .execute(&mut *mover)
        .await
        .expect("out of bob's sight");
    let mut tx = w.app.begin_as(&bob).await.expect("begin");
    let begin = ResolutionRepository::begin(&mut tx, conflict(a, b, b), "accepted");
    tokio::pin!(begin);
    tokio::select! {
        r = &mut begin => panic!("did not wait: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(400)) => {}
    }
    mover.commit().await.expect("commit");
    let e = begin.await.expect_err("bob no longer reads b").to_string();
    assert!(e.contains("CR02"), "as for a claim that is not there: {e}");
}

/// The row of an accepted challenge on a resolution may go (a seal deletes
/// some); what was decided on it stays decided.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_challenge_row_does_not_bring_a_resolution_back(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
    let on_it = w.challenge(w.stranger, first).await;
    w.settle(w.bob, on_it, "accepted").await;
    assert!(!w.standing(w.alice, first).await.0, "CALIBRATION");
    let gone = sqlx::query("DELETE FROM challenges WHERE id = $1")
        .bind(on_it)
        .execute(&w.pool)
        .await
        .expect("delete");
    assert_eq!(gone.rows_affected(), 1);
    assert!(!w.standing(w.alice, first).await.0, "still displaced");
}

/// Settling what one can read does not wait for a claim one cannot: not for
/// its row, and not for a resolver at work on it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolver_does_not_wait_for_a_claim_it_cannot_read(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    for round in ["its row is held", "a resolver is at work on it"] {
        let ours = w.private(w.team, &format!("ours, {round}")).await;
        let theirs = w.private(other, &format!("theirs, {round}")).await;
        let r = w
            .act(w.alice, conflict(ours, theirs, ours), "accepted", "x")
            .await
            .expect("alice reads both");
        let on_it = w.challenge(carol, r.resolution_claim_id).await;
        let unrelated = w.challenge(w.bob, ours).await;

        let mut row = w.pool.begin().await.expect("begin");
        let v = w.viewer(w.bob).await;
        let mut act = w.app.begin_as(&v).await.expect("begin");
        if round == "its row is held" {
            sqlx::query("UPDATE claims SET updated_at = now() WHERE id = $1")
                .bind(ours)
                .execute(&mut *row)
                .await
                .expect("hold the row");
        } else {
            resolve(
                &mut act,
                &v,
                None,
                w.bob,
                ResolutionSubject::Challenge(unrelated),
                says("accepted", "y"),
            )
            .await
            .expect("bob is at work on it");
        }
        // CALIBRATION: whoever reads both does wait for it.
        let both = w.act(w.alice, conflict(ours, theirs, ours), "accepted", "z");
        tokio::pin!(both);
        tokio::select! {
            r = &mut both => panic!("{round}: a reader of both did not wait: {r:?}"),
            () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
        }
        row.rollback().await.expect("release");
        act.commit().await.expect("release");
        both.await.expect("then it goes on");

        let mut row = w.pool.begin().await.expect("begin");
        let mut act = w.app.begin_as(&v).await.expect("begin");
        if round == "its row is held" {
            sqlx::query("UPDATE claims SET updated_at = now() WHERE id = $1")
                .bind(ours)
                .execute(&mut *row)
                .await
                .expect("hold the row");
        } else {
            resolve(
                &mut act,
                &v,
                None,
                w.bob,
                ResolutionSubject::Challenge(unrelated),
                says("rejected", "y"),
            )
            .await
            .expect("bob is at work on it");
        }
        for (what, ch) in [
            ("the challenge on her own claim", r.decided_challenge_id),
            ("the dispute about the resolution she reads", on_it),
        ] {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                w.act(carol, ResolutionSubject::Challenge(ch), "rejected", "n"),
            )
            .await
            .unwrap_or_else(|_| panic!("{round}: carol waits, settling {what}"))
            .expect("she writes the group");
        }
        act.commit().await.expect("release");
        row.rollback().await.expect("release");
        w.rows_agree().await;
    }
}

/// One session reads both claims of a conflict and another only the losing
/// one. They still take turns on what both can settle: the second sees the
/// first and challenges it, neither fails, and the rows say what the record
/// says.
#[sqlx::test(migrations = "../../migrations")]
async fn readers_of_one_side_and_of_both_take_turns(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    for round in 0..8 {
        let ours = w.private(w.team, &format!("ours{round}")).await;
        let theirs = w.private(other, &format!("theirs{round}")).await;
        let r = w
            .act(w.alice, conflict(ours, theirs, ours), "accepted", "x")
            .await
            .expect("alice reads both");
        let on_it = w.challenge(carol, r.resolution_claim_id).await;
        let gate = Arc::new(Barrier::new(2));
        let run = |by: Uuid, subject: ResolutionSubject, verdict: &'static str| {
            let gate = gate.clone();
            let w = &w;
            async move {
                let v = w.viewer(by).await;
                let mut tx = w.app.begin_as(&v).await.expect("begin");
                gate.wait().await;
                let r = resolve(&mut tx, &v, None, by, subject, says(verdict, "mine"))
                    .await
                    .unwrap_or_else(|e| panic!("round {round}, {verdict}: {e:?}"));
                tx.commit().await.expect("commit");
                r
            }
        };
        // The same dispute, in opposite ways.
        let (x, y) = tokio::join!(
            run(w.alice, ResolutionSubject::Challenge(on_it), "accepted"),
            run(carol, ResolutionSubject::Challenge(on_it), "rejected")
        );
        let (first, second) = if earlier(&x).is_none() {
            (x, y)
        } else {
            (y, x)
        };
        assert_eq!(earlier(&first), None, "round {round}");
        assert_eq!(
            earlier(&second),
            Some(first.resolution_claim_id),
            "round {round}: exactly one is first"
        );
        w.rows_agree().await;
        // The conflict again by the one, its losing side's challenge by the
        // other, who cannot know that it is the same conflict.
        tokio::join!(
            run(w.alice, conflict(ours, theirs, ours), "accepted"),
            run(
                carol,
                ResolutionSubject::Challenge(r.decided_challenge_id),
                "rejected"
            )
        );
        w.rows_agree().await;
        assert_eq!(w.state(r.decided_challenge_id).await, "rejected");
    }

    // Not only by luck: whoever is second waits for the claim they share.
    let ours = w.private(w.team, "ours").await;
    let theirs = w.private(other, "theirs").await;
    let hers = w.challenge(carol, theirs).await;
    let v = w.viewer(w.alice).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    resolve(
        &mut tx,
        &v,
        None,
        w.alice,
        conflict(ours, theirs, ours),
        says("accepted", "x"),
    )
    .await
    .expect("alice is first");
    let later = w.act(carol, ResolutionSubject::Challenge(hers), "accepted", "y");
    tokio::pin!(later);
    tokio::select! {
        r = &mut later => panic!("did not wait: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(700)) => {}
    }
    tx.commit().await.expect("commit");
    later.await.expect("second");
    w.rows_agree().await;
}

/// Each side's own reader settles a dispute at the same moment, on resolutions
/// of one conflict that decided opposite ways. They share no claim, so the
/// second meets the first only on the rows that show the conflict's answer, and
/// then works them out again: both go through, and the rows of both sides end
/// as the record gives them.
#[sqlx::test(migrations = "../../migrations")]
async fn readers_of_opposite_sides_leave_the_rows_as_the_record_gives_them(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    // Every pair of verdicts, each side first in turn. The rows are locked in
    // the order of their random ids, so each case runs several times.
    for round in 0..32 {
        let ours = w.private(w.team, &format!("ours{round}")).await;
        let theirs = w.private(other, &format!("theirs{round}")).await;
        let mut on = Vec::new();
        for (n, (by, winner)) in [(w.bob, theirs), (carol, ours)].into_iter().enumerate() {
            let r = w
                .act(w.alice, conflict(ours, theirs, winner), "accepted", "x")
                .await
                .expect("alice reads both");
            let dispute = w.challenge(by, r.resolution_claim_id).await;
            let verdict = if (round >> n) & 1 == 0 {
                "accepted"
            } else {
                "rejected"
            };
            on.push((by, ResolutionSubject::Challenge(dispute), verdict));
        }
        if round & 4 != 0 {
            on.reverse();
        }
        let (by, subject, verdict) = on[0];
        let v = w.viewer(by).await;
        let mut tx = w.app.begin_as(&v).await.expect("begin");
        resolve(&mut tx, &v, None, by, subject, says(verdict, "1"))
            .await
            .expect("the first writes its side");
        let (by, subject, verdict) = on[1];
        let later = w.act(by, subject, verdict, "2");
        tokio::pin!(later);
        tokio::select! {
            r = &mut later => panic!("round {round}: did not meet the first: {r:?}"),
            () = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
        }
        tx.commit().await.expect("commit");
        later.await.expect("the second writes its side");
        w.rows_agree().await;
    }
}

/// Resolutions that only their author can still read, their claims having
/// become private in two other groups: two answers to a conflict between them
/// still take turns.
#[sqlx::test(migrations = "../../migrations")]
async fn resolutions_whose_claims_are_all_out_of_sight_are_still_settled_in_turn(pool: PgPool) {
    let w = world(pool).await;
    let (_, one) = w.second_team().await;
    let two = fixture::verb_team_group(&w.pool, "rac-two", w.alice).await;
    let mut pair = Vec::new();
    for n in 0..2 {
        let a = w.public(&format!("a{n}")).await;
        let b = w.public(&format!("b{n}")).await;
        let r = w
            .act(w.bob, conflict(a, b, a), "accepted", "x")
            .await
            .expect("bob writes the team");
        if n == 1 {
            // Out of force already, so that settling against it changes no
            // answer about a claim whose group bob does not write.
            let on_it = w.challenge(w.stranger, r.resolution_claim_id).await;
            w.settle(w.bob, on_it, "accepted").await;
        }
        w.home(&[a], one, GROUP).await.expect("narrow a");
        w.home(&[b], two, GROUP).await.expect("narrow b");
        pair.push(r.resolution_claim_id);
    }
    assert_eq!(
        w.tenancy(pair[0]).await,
        w.tenancy(pair[1]).await,
        "CALIBRATION: both in their author's own group"
    );
    let v = w.viewer(w.bob).await;
    let mut tx = w.app.begin_as(&v).await.expect("begin");
    let first = resolve(
        &mut tx,
        &v,
        None,
        w.bob,
        conflict(pair[0], pair[1], pair[0]),
        says("accepted", "1"),
    )
    .await
    .expect("first");
    let later = w.act(w.bob, conflict(pair[1], pair[0], pair[0]), "accepted", "2");
    tokio::pin!(later);
    tokio::select! {
        r = &mut later => panic!("did not wait: {r:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(700)) => {}
    }
    tx.commit().await.expect("commit");
    assert_eq!(
        earlier(&later.await.expect("second")),
        Some(first.resolution_claim_id)
    );
}

// ---- sealing --------------------------------------------------------------

impl World {
    /// Seal `claim` as the superuser: the ciphertext row alone.
    async fn seal(&self, claim: Uuid, group: Uuid) {
        sqlx::query(
            "INSERT INTO group_key_epochs (group_id, epoch, wrapped_key, status) \
             VALUES ($1, 1, '\\x00', 'active') ON CONFLICT DO NOTHING",
        )
        .bind(group)
        .execute(&self.pool)
        .await
        .expect("key epoch");
        sqlx::query(
            "INSERT INTO claim_encryption \
                 (claim_id, group_id, epoch, encrypted_content, privacy_tier) \
             VALUES ($1, $2, 1, '\\x00', 'fully_private')",
        )
        .bind(claim)
        .bind(group)
        .execute(&self.pool)
        .await
        .expect("seal");
    }

    async fn sealed(&self, claim: Uuid) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM claim_encryption WHERE claim_id = $1)")
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("sealed")
    }

    async fn reads(&self, v: &Viewer, claim: Uuid) -> bool {
        let mut read = self.app.read_as(v).await.expect("read");
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&mut *read)
            .await
            .expect("count");
        read.commit().await.expect("end");
        n == 1
    }

    /// A conflict answered against `on` before 471, with its reason.
    async fn settled_before(&self, on: Uuid, winner: Uuid, reason: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation, \
                    state, resolved_by, resolved_at, resolution_details) \
             VALUES ($1, $2, 'contradicting_evidence', 'old', 'accepted', $2, now(), \
                     jsonb_build_object('winner_id', $3::text, 'reason', $4::text)) \
             RETURNING id",
        )
        .bind(on)
        .bind(self.alice)
        .bind(winner)
        .bind(reason)
        .fetch_one(&self.pool)
        .await
        .expect("an answer from before 471")
    }

    /// Everything the database keeps with `claim`, its record included.
    async fn kept(&self, claim: Uuid) -> String {
        let record: Option<String> = sqlx::query_scalar(
            "SELECT to_jsonb(r)::text FROM claim_resolutions r WHERE resolution_claim_id = $1",
        )
        .bind(claim)
        .fetch_optional(&self.pool)
        .await
        .expect("record");
        everything_kept_with(&self.pool, claim).await + &record.unwrap_or_default()
    }
}

/// A resolution kept on the losing side belongs to that side: sealing the
/// winner, which its readers cannot see, changes nothing of it or of what they
/// wrote about it. Sealing the claim it settles takes the words of all.
#[sqlx::test(migrations = "../../migrations")]
async fn sealing_the_unseen_winner_changes_nothing_on_the_losing_side(pool: PgPool) {
    let w = world(pool).await;
    let (carol, other) = w.second_team().await;
    let ours = w.private(w.team, "ours").await;
    let theirs = w.private(other, "theirs").await;
    let r = w
        .act(w.alice, conflict(ours, theirs, ours), "accepted", "WORDS 1")
        .await
        .expect("alice reads both");
    let on_it = w.challenge(carol, r.resolution_claim_id).await;
    let about = w
        .act(
            carol,
            ResolutionSubject::Challenge(on_it),
            "rejected",
            "WORDS 2",
        )
        .await
        .expect("carol, about the resolution");
    let own = w
        .act(
            carol,
            ResolutionSubject::Challenge(r.decided_challenge_id),
            "rejected",
            "WORDS 3",
        )
        .await
        .expect("carol, about her claim");
    // The same decision between the same two, by its other shape: once carol
    // has answered on her own, the pair is settled on her side alone.
    let side = w
        .act(w.alice, conflict(ours, theirs, ours), "accepted", "WORDS 4")
        .await
        .expect("again");
    // CONTROL: a conflict that is not kept to one side.
    let near = w.private(w.team, "near").await;
    let plain = w
        .act(w.alice, conflict(ours, near, ours), "accepted", "WORDS 5")
        .await
        .expect("both of the team");
    let theirs_too = [&r, &about, &own, &side].map(|x| x.resolution_claim_id);
    let keep = || async {
        let mut all = Vec::new();
        for c in theirs_too.into_iter().chain([theirs]) {
            all.push(w.kept(c).await);
        }
        all
    };

    let before = keep().await;
    assert!(before.iter().take(4).all(|t| t.contains("WORDS")));
    w.seal(ours, w.team).await;
    assert_eq!(keep().await, before);
    assert!(
        !w.kept(plain.resolution_claim_id).await.contains("WORDS"),
        "CONTROL: the seal takes the words where the winner's readers are"
    );

    w.seal(theirs, other).await;
    for (n, c) in theirs_too.into_iter().enumerate() {
        let text = w.kept(c).await;
        assert!(!text.contains("WORDS"), "{n}: {text}");
    }
}

/// With the words of a resolution go its vector in the second store, the text
/// of a challenge its own group filed on it, and the lesson drawn from it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_vector_the_challenge_text_and_the_lesson(pool: PgPool) {
    let w = world(pool).await;
    let kept = w.private(w.team, "kept").await;
    let claim = w.private(w.team, "to be sealed").await;
    let mut settled = Vec::new();
    for c in [claim, kept] {
        let ch = w.challenge(w.bob, c).await;
        let r = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
        let on_it = w.challenge(w.bob, r).await;
        sqlx::query(
            "INSERT INTO learning_events (challenge_id, conflict_claim_a, resolution, lesson) \
             VALUES ($1, $2, 'the decision', 'the lesson')",
        )
        .bind(on_it)
        .bind(r)
        .execute(&w.pool)
        .await
        .expect("lesson");
        let n = sqlx::query(
            "INSERT INTO claim_embeddings (claim_id, space_id, vector, owner_group_id, visibility) \
             SELECT $1, s.id, array_fill(0.1::real, ARRAY[s.dimension])::vector, $2, 'group' \
               FROM embedding_spaces s ORDER BY s.id LIMIT 1",
        )
        .bind(r)
        .bind(w.team)
        .execute(&w.pool)
        .await
        .expect("vector")
        .rows_affected();
        assert_eq!(n, 1, "CALIBRATION: a vector to lose");
        settled.push((r, on_it));
    }
    let said = |(r, ch): (Uuid, Uuid)| {
        let pool = &w.pool;
        async move {
            sqlx::query_as::<_, (i64, String, String, String)>(
                "SELECT (SELECT count(*) FROM claim_embeddings WHERE claim_id = $1), \
                        ch.explanation, l.resolution, l.lesson \
                   FROM challenges ch JOIN learning_events l ON l.challenge_id = ch.id \
                  WHERE ch.id = $2",
            )
            .bind(r)
            .bind(ch)
            .fetch_one(pool)
            .await
            .expect("read back")
        }
    };
    let whole = (
        1,
        "the cited figure contradicts its source".to_string(),
        "the decision".to_string(),
        "the lesson".to_string(),
    );
    assert_eq!(said(settled[0]).await, whole);
    w.seal(claim, w.team).await;
    let gone = "[sealed]".to_string();
    assert_eq!(
        said(settled[0]).await,
        (0, gone.clone(), gone.clone(), gone)
    );
    assert_eq!(said(settled[1]).await, whole, "another claim's stay");
}

/// A resolution of a new claim of `w`'s team, one of that resolution, and the
/// claim; each resolution carries a label of its author's beside its own two.
async fn labelled(w: &World) -> (Uuid, [Uuid; 2]) {
    let claim = w.private(w.team, "settled").await;
    let ch = w.challenge(w.bob, claim).await;
    let first = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
    let on_it = w.challenge(w.bob, first).await;
    let second = w
        .settle(w.alice, on_it, "rejected")
        .await
        .resolution_claim_id;
    let n = sqlx::query("UPDATE claims SET labels = labels || 'A WORD'::text WHERE id = ANY($1)")
        .bind([first, second].as_slice())
        .execute(&w.pool)
        .await
        .expect("label")
        .rows_affected();
    assert_eq!(n, 2);
    (claim, [first, second])
}

async fn labels(w: &World, claim: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&w.pool)
        .await
        .expect("labels")
}

/// What a blanked resolution keeps of its labels: the two the server sets.
const SERVER_LABELS: [&str; 2] = ["resolution", "telemetry"];

/// A resolution blanked by a seal keeps the server's two labels and no other, at
/// either level (564), also when it had lost one of them. One about another claim
/// keeps its own, and so does one with ciphertext of its own, which this act does
/// not write.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_labels_of_the_resolutions_it_blanks(pool: PgPool) {
    let w = world(pool).await;
    let (claim, taken) = labelled(&w).await;
    let (_, kept) = labelled(&w).await;
    let (other, [own, about_own]) = labelled(&w).await;
    let whole = labels(&w, kept[0]).await;
    assert_eq!(whole.len(), 3, "CALIBRATION: {whole:?}");
    sqlx::query("UPDATE claims SET labels = '{A WORD}' WHERE id = $1")
        .bind(taken[1])
        .execute(&w.pool)
        .await
        .expect("relabel");
    w.seal(claim, w.team).await;
    for r in taken {
        assert_eq!(labels(&w, r).await, SERVER_LABELS);
    }
    for r in kept {
        assert_eq!(labels(&w, r).await, whole, "another claim's stay");
    }
    w.seal(own, w.team).await;
    w.seal(other, w.team).await;
    assert_eq!(labels(&w, own).await, whole, "sealed for itself");
    assert_eq!(labels(&w, about_own).await, SERVER_LABELS);
}

/// A blanked resolution is no text to work on: no embedding job is queued for
/// it, the embedding backfill and the decomposition queue pass it by, and recall
/// does not return it for a question that is near everything that has a vector.
#[sqlx::test(migrations = "../../migrations")]
async fn a_blanked_resolution_is_not_embedded_decomposed_or_recalled(pool: PgPool) {
    use epigraph_db::ClaimRepository;

    let w = world(pool).await;
    let open = w.private(w.team, "an open claim that is not sealed").await;
    let (claim, taken) = labelled(&w).await;
    w.seal(claim, w.team).await;

    let queued: Vec<String> = sqlx::query_scalar(
        "SELECT payload::text FROM jobs WHERE job_type = 'embedding_generation'",
    )
    .fetch_all(&w.pool)
    .await
    .expect("jobs");
    let queued = |id: Uuid| queued.iter().any(|p| p.contains(&id.to_string()));
    let (_scoped, all) = fixture::bypass(&w.pool).await;
    let owed = ClaimRepository::find_claims_needing_embeddings(&w.pool, &all, &[], 1000)
        .await
        .expect("the backfill's list");
    let alice = w.viewer(w.alice).await;
    let whole: Vec<Uuid> = ClaimRepository::list_undecomposed(&w.pool, &alice, 1000, 0)
        .await
        .expect("the decomposition queue")
        .into_iter()
        .map(|c| c.id.as_uuid())
        .collect();
    let vector = format!("[{}]", vec!["0.1"; 1536].join(","));
    for (id, text) in &owed {
        ClaimRepository::store_backfilled_embedding(&w.pool, &all, *id, text, &vector)
            .await
            .expect("embed what is owed");
    }
    let found: Vec<Uuid> = ClaimRepository::search_hybrid_scoped(
        &w.pool, &alice, &vector, "heron", 1000, 60, 1000, None, None,
    )
    .await
    .expect("recall")
    .into_iter()
    .map(|h| h.claim_id)
    .collect();

    assert!(
        queued(open)
            && owed.iter().any(|(id, _)| *id == open)
            && whole.contains(&open)
            && found.contains(&open),
        "CALIBRATION: an open claim is in all four"
    );
    for r in taken {
        assert!(!queued(r), "no embedding job");
        assert!(!owed.iter().any(|(id, _)| *id == r), "not owed a vector");
        assert!(!whole.contains(&r), "not to be decomposed");
        assert!(!found.contains(&r), "not recalled");
    }
}

/// 564's undo restores 471's body, under which the labels stay, and refuses
/// where it is not the last word; 564 refuses a body it was not written from.
#[sqlx::test(migrations = "../../migrations")]
async fn the_564_undo_restores_471s_body_and_564_re_applies(pool: PgPool) {
    let w = world(pool).await;
    let with = catalog(&w.pool).await;
    let undo = &repo_file("docs/runbooks/564-undo.sql");
    let up = &repo_file("migrations/564_blanked_resolution_labels.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(undo)
            .execute(&w.pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let now = catalog(&w.pool).await;
        let changed: Vec<_> = now.symmetric_difference(&with).collect();
        assert_eq!(changed.len(), 2, "{run}: {changed:?}");
        assert!(changed
            .iter()
            .all(|l| l.starts_with("fn epigraph_resolution_scrub()")));
    }
    let body: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE oid = 'public.epigraph_resolution_scrub()'::regprocedure",
    )
    .fetch_one(&w.pool)
    .await
    .expect("body");
    assert!(repo_file("migrations/471_resolutions_are_claims.sql").contains(&body));
    let (claim, taken) = labelled(&w).await;
    w.seal(claim, w.team).await;
    assert_eq!(labels(&w, taken[0]).await.len(), 3, "471 kept them");

    let apply = |sql: String| {
        let pool = w.pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            let done = sqlx::raw_sql(&sql).execute(&mut *tx).await;
            match done {
                Ok(_) => tx.commit().await.map(|()| String::new()),
                Err(e) => Ok(e
                    .as_database_error()
                    .and_then(|d| d.code().map(|c| c.to_string()))
                    .expect("a refusal")),
            }
            .expect("commit")
        }
    };
    assert_eq!(apply(up.clone()).await, "", "564 re-applies");
    assert_eq!(catalog(&w.pool).await, with);
    assert_eq!(apply(up.clone()).await, "55000", "not over its own body");
    let later = up
        .split_once("-- 471's body; delta")
        .expect("the function")
        .1
        .split_once('\n')
        .expect("a line")
        .1
        .replace("    LOOP\n", "    -- later\n    LOOP\n");
    assert_eq!(apply(later).await, "", "a later body");
    let theirs = catalog(&w.pool).await;
    assert_ne!(theirs, with);
    // On one connection: the script opens a transaction and a refusal leaves it
    // aborted, so it is closed here before the connection goes back.
    let mut conn = w.pool.acquire().await.expect("a connection");
    let refused = sqlx::raw_sql(undo).execute(&mut *conn).await;
    let code = refused
        .expect_err("the undo refuses a later body")
        .as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("55000"));
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("close it");
    drop(conn);
    assert_eq!(catalog(&w.pool).await, theirs);
}

/// A seal waits for the resolutions being written about those it takes, also
/// by a resolver who cannot read the sealed claim, and takes their words too,
/// however often a new one appears while it waits.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_words_of_resolutions_written_while_it_waits(pool: PgPool) {
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(500));
    let w = world(pool).await;
    let (_, one) = w.second_team().await;
    let two = fixture::verb_team_group(&w.pool, "rac-two", w.alice).await;
    let (a, b) = (w.public("a").await, w.public("b").await);
    let mut held = Vec::new();
    for _ in 0..2 {
        let r = w
            .act(w.bob, conflict(a, b, a), "accepted", "WORDS")
            .await
            .expect("bob reads both")
            .resolution_claim_id;
        held.push((r, w.challenge(w.stranger, r).await));
    }
    // The seal locks by id: it meets the first one before the last one.
    held.sort_unstable();
    let ((first, on_first), (last, _)) = (held[0], held[1]);
    w.home(&[a], one, GROUP).await.expect("a");
    w.home(&[b], two, GROUP).await.expect("b");
    let v = w.viewer(w.bob).await;
    assert!(
        !w.reads(&v, a).await && w.reads(&v, first).await,
        "CALIBRATION"
    );

    let mut writing = w.app.begin_as(&v).await.expect("begin");
    let subject = ResolutionSubject::Challenge(on_first);
    let next = resolve(
        &mut writing,
        &v,
        None,
        w.bob,
        subject,
        says("rejected", "WORDS"),
    )
    .await
    .expect("bob settles it")
    .resolution_claim_id;
    let mut later = w.pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR KEY SHARE")
        .bind(last)
        .execute(&mut *later)
        .await
        .expect("hold the last one");

    let seal = w.seal(a, one);
    tokio::pin!(seal);
    tokio::select! {
        () = &mut seal => panic!("the seal did not wait"),
        () = pause() => {}
    }
    writing.commit().await.expect("commit");
    // It has the first now and waits for the last. One more is written about
    // the one just committed.
    tokio::select! {
        () = &mut seal => panic!("the seal did not wait for the last one"),
        () = pause() => {}
    }
    let on_next = w.challenge(w.bob, next).await;
    let mut writing = w.app.begin_as(&v).await.expect("begin");
    let subject = ResolutionSubject::Challenge(on_next);
    let newest = resolve(
        &mut writing,
        &v,
        None,
        w.bob,
        subject,
        says("rejected", "WORDS"),
    )
    .await
    .expect("and that one")
    .resolution_claim_id;
    later.rollback().await.expect("release the last one");
    tokio::select! {
        () = &mut seal => {}
        () = pause() => {}
    }
    writing.commit().await.expect("commit");
    if !w.sealed(a).await {
        seal.await;
    }
    for (what, c) in [
        ("first", first),
        ("last", last),
        ("next", next),
        ("newest", newest),
    ] {
        let text = w.kept(c).await;
        assert!(!text.contains("WORDS"), "{what}: {text}");
    }
}

/// What a resolution kept to one side copied of the answers from before 471:
/// the seal of the other claim takes what was said of that claim, whether or
/// not its challenge row is still there, and leaves what was said of this one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_copied_earlier_answer_on_the_sealed_claim_only(pool: PgPool) {
    let w = world(pool).await;
    let (_, other) = w.second_team().await;
    for row_goes in [false, true] {
        let ours = w.private(w.team, &format!("ours {row_goes}")).await;
        let theirs = w.private(other, &format!("theirs {row_goes}")).await;
        w.settled_before(ours, theirs, "SAID OF OURS").await;
        let on_theirs = w.settled_before(theirs, ours, "SAID OF THEIRS").await;
        let r = w
            .act(w.alice, conflict(ours, theirs, theirs), "accepted", "WORDS")
            .await
            .expect("alice reads both")
            .resolution_claim_id;
        let before = w.kept(r).await;
        for said in ["SAID OF OURS", "SAID OF THEIRS", "WORDS"] {
            assert!(before.contains(said), "CALIBRATION: {said}: {before}");
        }
        if row_goes {
            sqlx::query("DELETE FROM challenges WHERE id = $1")
                .bind(on_theirs)
                .execute(&w.pool)
                .await
                .expect("delete");
        }
        w.seal(theirs, other).await;
        let after = w.kept(r).await;
        assert!(!after.contains("SAID OF THEIRS"), "{row_goes}: {after}");
        assert!(
            after.contains("SAID OF OURS") && after.contains("WORDS"),
            "{row_goes}: this side's words stay: {after}"
        );
        assert!(
            after.contains(&on_theirs.to_string()),
            "{row_goes}: that it was answered stays on record: {after}"
        );
        w.seal(ours, w.team).await;
        let after = w.kept(r).await;
        assert!(
            !after.contains("SAID OF") && !after.contains("WORDS"),
            "{row_goes}: {after}"
        );
    }
}

/// A vector that is being written while its claim is sealed goes too, and the
/// two do not lock each other out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_a_vector_written_while_it_waits(pool: PgPool) {
    const STORE: &str =
        "INSERT INTO claim_embeddings (claim_id, space_id, vector, owner_group_id, visibility) \
         SELECT $1, s.id, array_fill(0.1::real, ARRAY[s.dimension])::vector, $2, 'group' \
           FROM embedding_spaces s ORDER BY s.id LIMIT 1 \
         ON CONFLICT (claim_id, space_id) DO UPDATE SET vector = EXCLUDED.vector";
    let w = world(pool).await;
    for again in [false, true] {
        let claim = w.private(w.team, &format!("c {again}")).await;
        let ch = w.challenge(w.bob, claim).await;
        let r = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
        let store = || sqlx::query(STORE).bind(r).bind(w.team);
        let mut writer = w.pool.begin().await.expect("begin");
        if again {
            store().execute(&w.pool).await.expect("a first vector");
            sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE")
                .bind(r)
                .execute(&mut *writer)
                .await
                .expect("hold the claim");
        } else {
            store().execute(&mut *writer).await.expect("a vector");
        }
        let seal = w.seal(claim, w.team);
        tokio::pin!(seal);
        tokio::select! {
            () = &mut seal => panic!("again {again}: the seal did not wait"),
            () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
        }
        // The seal keeps waiting on its own connection meanwhile.
        let write = async {
            if again {
                store()
                    .execute(&mut *writer)
                    .await
                    .expect("the vector anew");
            }
            writer.commit().await.expect("commit");
        };
        tokio::join!(write, seal);
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM claim_embeddings WHERE claim_id = $1")
                .bind(r)
                .fetch_one(&w.pool)
                .await
                .expect("count");
        assert_eq!(left, 0, "again {again}");
    }
}

/// A seal leaves no vector of a resolution's evidence (migration 449). Whoever
/// writes one holds the evidence row and not the claim: one already there goes,
/// and so does one written or replaced while the seal waits for that row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_leaves_no_vector_of_a_resolutions_evidence(pool: PgPool) {
    const STORE: &str = "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
         SELECT e.id, s.id, array_fill(0.2::real, ARRAY[s.dimension])::vector \
           FROM evidence e CROSS JOIN (SELECT * FROM embedding_spaces \
                                        WHERE holds = 'evidence' ORDER BY id LIMIT 1) s \
          WHERE e.claim_id = $1 \
         ON CONFLICT (evidence_id, space_id) DO UPDATE SET vector = EXCLUDED.vector";
    let w = world(pool).await;
    let vectors = |r: Uuid| {
        let pool = &w.pool;
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM evidence_embeddings v \
                   JOIN evidence e ON e.id = v.evidence_id WHERE e.claim_id = $1",
            )
            .bind(r)
            .fetch_one(pool)
            .await
            .expect("count")
        }
    };
    let kept = w.private(w.team, "kept").await;
    let ch = w.challenge(w.bob, kept).await;
    let other = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
    let stored = sqlx::query(STORE).bind(other).execute(&w.pool).await;
    stored.expect("a vector on another claim's resolution");
    assert!(vectors(other).await > 0, "CALIBRATION: it carries evidence");

    for (there, written) in [(true, false), (false, true), (true, true)] {
        let case = format!("there before {there}, written while the seal waits {written}");
        let claim = w.private(w.team, &case).await;
        let ch = w.challenge(w.bob, claim).await;
        let r = w.settle(w.alice, ch, "accepted").await.resolution_claim_id;
        if there {
            let stored = sqlx::query(STORE).bind(r).execute(&w.pool).await;
            stored.expect("a first vector");
            assert!(vectors(r).await > 0, "CALIBRATION: a vector to lose");
        }
        if written {
            // As `store_embedding_in_space_as`: the evidence row, then the vector.
            let mut writer = w.pool.begin().await.expect("begin");
            sqlx::query("SELECT 1 FROM evidence WHERE claim_id = $1 FOR NO KEY UPDATE")
                .bind(r)
                .execute(&mut *writer)
                .await
                .expect("hold the evidence row");
            let seal = w.seal(claim, w.team);
            tokio::pin!(seal);
            tokio::select! {
                () = &mut seal => panic!("{case}: the seal did not wait"),
                () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
            }
            // The seal keeps waiting on its own connection meanwhile.
            let write = async {
                let stored = sqlx::query(STORE).bind(r).execute(&mut *writer).await;
                assert!(stored.expect("no deadlock").rows_affected() > 0, "{case}");
                writer.commit().await.expect("commit");
            };
            tokio::join!(write, seal);
        } else {
            w.seal(claim, w.team).await;
        }
        assert_eq!(vectors(r).await, 0, "{case}");
    }
    assert!(vectors(other).await > 0, "another claim's stay");
}
