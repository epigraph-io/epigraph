//! A resolution is a claim, and resolving again challenges the earlier one
//! (migration 453, `epigraph_service::resolutions`; backlog 915dc064).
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
        (done.challenges_resolution_id, done.filed_challenge_id),
        (None, None)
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
    for (by, verdict) in [(w.bob, "rejected"), (w.alice, "rejected")] {
        let before = w.sizes().await;
        let next = w.settle(by, ch, verdict).await;
        let after = w.sizes().await;
        assert_eq!(
            (after.0 - before.0, after.1 - before.1, after.2 - before.2),
            (1, 1, 1),
            "one claim and one challenge"
        );
        assert_ne!(next.resolution_claim_id, first.resolution_claim_id);
        assert_eq!(
            next.challenges_resolution_id,
            Some(first.resolution_claim_id),
            "the one in force, which is still the first"
        );
        let auto = next.filed_challenge_id.expect("a challenge");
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
        assert_eq!(ground[0].filed_challenge_id, Some(auto));
        assert_eq!(
            w.standing(w.stranger, next.resolution_claim_id).await,
            (false, false)
        );
        filed.push(auto);
    }
    assert_ne!(filed[0], filed[1]);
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
    assert_eq!(two.challenges_resolution_id, Some(one.resolution_claim_id));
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
        let auto = second.filed_challenge_id.expect("auto");
        assert_eq!(w.state(ch).await, "accepted", "until it is settled");

        let before = w.sizes().await;
        let judged = w.settle(w.alice, auto, verdict).await;
        let after = w.sizes().await;
        assert_eq!(
            (after.0 - before.0, after.1 - before.1, after.2 - before.2),
            (1, 0, 1),
            "{verdict}: it ends here: one claim, no new challenge"
        );
        assert_eq!(judged.filed_challenge_id, None);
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
    assert!(ChallengeRepository::withdraw_as_challenger(
        &mut *tx,
        &v,
        second.filed_challenge_id.expect("auto")
    )
    .await
    .expect("withdraw"));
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
    let auto = second.filed_challenge_id.expect("auto");
    w.settle(w.alice, auto, "accepted").await;
    assert_eq!(w.state(ch).await, "rejected");
    // Bob's side is contested in turn, and the contest succeeds.
    let again = w.settle(w.alice, auto, "rejected").await;
    assert_eq!(w.state(ch).await, "rejected", "pending changes nothing");
    w.settle(w.bob, again.filed_challenge_id.expect("auto"), "accepted")
        .await;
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
    assert_eq!(next.challenges_resolution_id, None);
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
        let (first, second) = if x.challenges_resolution_id.is_none() {
            firsts.insert("alice");
            (x, y)
        } else {
            firsts.insert("bob");
            (y, x)
        };
        assert_eq!(first.challenges_resolution_id, None, "round {round}");
        assert_eq!(
            second.challenges_resolution_id,
            Some(first.resolution_claim_id),
            "round {round}"
        );
        assert_eq!(first.decided_challenge_id, second.decided_challenge_id);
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
    assert_eq!(two.challenges_resolution_id, Some(one.resolution_claim_id));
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
    let auto = second.filed_challenge_id.expect("auto");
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
        "SELECT public.epigraph_resolution_project(gen_random_uuid())",
        "SELECT public.epigraph_resolution_in_force('x')",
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
        None,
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

#[sqlx::test(migrations = "../../migrations")]
async fn two_private_teams_are_refused_and_an_unwritable_home_too(pool: PgPool) {
    let w = world(pool).await;
    let other = fixture::verb_team_group(&w.pool, "rac-other", w.alice).await;
    let ours = w.private(w.team, "ours").await;
    let theirs = w.private(other, "theirs").await;
    let open = w.public("open").await;
    let before = w.sizes().await;
    // Alice reads and writes both.
    let e = refusal(
        w.act(w.alice, conflict(ours, theirs, ours), "accepted", "x")
            .await,
    );
    assert!(e.contains("RSV02"), "{e}");
    // Bob reads the other team's claim but does not write there.
    fixture::verb_team_group_add(&w.pool, other, w.bob, "reader").await;
    let e = refusal(
        w.act(w.bob, conflict(open, theirs, theirs), "accepted", "x")
            .await,
    );
    assert!(e.contains("RSV03"), "{e}");
    assert_eq!(w.sizes().await, before);
}

/// Bob settled a public claim against the other team's private one through
/// Alice; a team mate who cannot read the decision is not told what it was.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_the_session_cannot_read_is_refused_without_naming_it(pool: PgPool) {
    let w = world(pool).await;
    let other = fixture::verb_team_group(&w.pool, "rac-other", w.alice).await;
    let theirs = w.private(other, "theirs").await;
    let open = w.public("open").await;
    let r = w
        .act(w.alice, conflict(open, theirs, theirs), "accepted", "x")
        .await
        .expect("alice writes both groups");
    let e = refusal(
        w.act(
            w.bob,
            ResolutionSubject::Challenge(r.decided_challenge_id),
            "rejected",
            "x",
        )
        .await,
    );
    assert!(e.contains("RSV01"), "{e}");
    assert!(!e.contains(&theirs.to_string()), "{e}");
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
        .settle(
            w.alice,
            second.filed_challenge_id.expect("auto"),
            "accepted",
        )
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
    w.settle(w.bob, two.filed_challenge_id.expect("auto"), "accepted")
        .await;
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

/// A challenge settled before 453 has no resolution claim. The next answer is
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
        .expect("a binary older than 453 settles on a database at 453");
    tx.commit().await.expect("commit");
    assert!(
        w.about(w.alice, claim).await.is_empty(),
        "no claim is made up"
    );

    let next = w.settle(w.bob, ch, "rejected").await;
    assert_eq!(next.challenges_resolution_id, None);
    let prior: serde_json::Value = sqlx::query_scalar(
        "SELECT prior_decision FROM claim_resolutions WHERE resolution_claim_id = $1",
    )
    .bind(next.resolution_claim_id)
    .fetch_one(&w.pool)
    .await
    .expect("record");
    assert_eq!(prior["state"], "accepted");
    assert_eq!(prior["resolved_by"], w.alice.to_string());
    assert_eq!(w.state(ch).await, "rejected");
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
                || COALESCE(p.proacl::text, '-') \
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
/// refuses to settle anything rather than settle it the old way; 453 applies
/// again.
#[sqlx::test(migrations = "../../migrations")]
async fn below_453_the_new_code_writes_nothing_and_the_undo_is_clean(pool: PgPool) {
    let w = world(pool).await;
    let claim = w.public("c").await;
    let ch = w.challenge(w.stranger, claim).await;
    let with = catalog(&w.pool).await;
    let undo = &repo_file("docs/runbooks/453-undo.sql");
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
        assert!(now.is_subset(&with), "{run}: the undo only removes");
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
    sqlx::raw_sql(&repo_file("migrations/453_resolutions_are_claims.sql"))
        .execute(&mut *tx)
        .await
        .expect("453 re-applies after its undo");
    tx.commit().await.expect("commit");
    assert_eq!(catalog(&w.pool).await, with);
    w.settle(w.bob, ch, "accepted").await;
}
