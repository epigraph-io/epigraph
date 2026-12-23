//! The operator verbs that move or hide claims, over claims that have
//! resolutions (migration 471): the resolutions go along, are recorded and
//! counted, and come back with the reversal. Driven through the real binary;
//! the resolutions are written by the service on the application role.

mod viewer_fixture;

use std::path::{Path, PathBuf};
use std::process::Command;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ChallengeRepository, ResolutionSubject, ScopedPool, SessionGucMode};
use epigraph_service::resolutions::{resolve, Decision, Resolved};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");

struct Run {
    code: i32,
    out: String,
}

struct Fx {
    pool: PgPool,
    app: ScopedPool,
    dir: PathBuf,
    operator: Uuid,
    /// The operator's own group.
    own: Uuid,
    /// An agent linked to the operator, and its own group.
    agent: Uuid,
    agent_group: Uuid,
    /// Another writer of `src`.
    other: Uuid,
    src: Uuid,
    dst: Uuid,
    stranger: Uuid,
}

async fn seed(pool: PgPool) -> Fx {
    let (operator, own) = fixture::seed_human_operator(&pool, "ores-operator").await;
    let (other, _) = fixture::seed_human_operator(&pool, "ores-other").await;
    let (agent, agent_group) = fixture::seed_agent_with_group(&pool, "ores-agent").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "ores-stranger").await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(agent)
        .bind(operator)
        .execute(&pool)
        .await
        .expect("link the agent");
    let src = fixture::verb_team_group(&pool, "ores-src", operator).await;
    let dst = fixture::verb_team_group(&pool, "ores-dst", operator).await;
    fixture::verb_team_group_add(&pool, src, other, "writer").await;
    let app = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Transaction,
        "epigraph_app",
    )
    .await
    .expect("application-role pool");
    let dir = std::env::temp_dir().join(format!("operator-resolutions-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Fx {
        pool,
        app,
        dir,
        operator,
        own,
        agent,
        agent_group,
        other,
        src,
        dst,
        stranger,
    }
}

type Place = (Uuid, String);

fn at(group: Uuid, visibility: &str) -> Place {
    (group, visibility.to_string())
}

impl Fx {
    async fn claim(&self, author: Uuid, group: Uuid, visibility: &str, content: &str) -> Uuid {
        let id = fixture::seed_public_claim(&self.pool, author, content).await;
        sqlx::query("UPDATE claims SET owner_group_id = $2, visibility = $3 WHERE id = $1")
            .bind(id)
            .bind(group)
            .bind(visibility)
            .execute(&self.pool)
            .await
            .expect("own it");
        id
    }

    async fn challenge(&self, by: Uuid, claim: Uuid) -> Uuid {
        let v = Viewer::resolve(&self.pool, by).await.expect("viewer");
        let mut tx = self.app.begin_as(&v).await.expect("begin");
        let id = ChallengeRepository::create(&mut *tx, claim, Some(by), "factual_error", "why")
            .await
            .expect("a reader files a challenge");
        tx.commit().await.expect("commit");
        id
    }

    async fn act(&self, by: Uuid, subject: ResolutionSubject, verdict: &str) -> Resolved {
        let v = Viewer::resolve(&self.pool, by).await.expect("viewer");
        let mut tx = self.app.begin_as(&v).await.expect("begin");
        let decision = Decision {
            verdict,
            reasoning: Some("because"),
            evidence: Some("the source"),
            details: None,
        };
        let done = resolve(&mut tx, &v, None, by, subject, decision)
            .await
            .expect("resolves");
        tx.commit().await.expect("commit");
        done
    }

    /// Three resolutions about `claim`, the third about the second's dispute
    /// of the first.
    async fn disputed(
        &self,
        claim: Uuid,
        challenger: Uuid,
        first: Uuid,
        second: Uuid,
    ) -> [Uuid; 3] {
        let ch = ResolutionSubject::Challenge(self.challenge(challenger, claim).await);
        let one = self.act(first, ch, "accepted").await;
        let two = self.act(second, ch, "rejected").await;
        let dispute = ResolutionSubject::Challenge(two.filed_challenge_ids[0]);
        let three = self.act(second, dispute, "accepted").await;
        [one, two, three].map(|r| r.resolution_claim_id)
    }

    async fn conflict(&self, a: Uuid, b: Uuid, winner: Uuid) -> Uuid {
        let subject = ResolutionSubject::Conflict { a, b, winner };
        self.act(self.operator, subject, "accepted")
            .await
            .resolution_claim_id
    }

    async fn places(&self, claims: &[Uuid]) -> Vec<Place> {
        let mut out = Vec::new();
        for id in claims {
            out.push(
                sqlx::query_as("SELECT owner_group_id, visibility::text FROM claims WHERE id = $1")
                    .bind(id)
                    .fetch_one(&self.pool)
                    .await
                    .expect("claim"),
            );
        }
        out
    }

    /// Everything a move of these claims can write.
    async fn everything(&self) -> Vec<String> {
        let mut out = Vec::new();
        for table in [
            "claims",
            "evidence",
            "reasoning_traces",
            "challenges",
            "claim_versions",
            "claim_resolutions",
            "edges",
        ] {
            let rows: Vec<String> = sqlx::query_scalar(&format!(
                "SELECT '{table} ' || (to_jsonb(t) - 'updated_at')::text FROM {table} t ORDER BY 1"
            ))
            .fetch_all(&self.pool)
            .await
            .unwrap_or_else(|e| panic!("read {table}: {e}"));
            out.extend(rows);
        }
        out
    }

    /// Every row that hangs off a resolution, and its record, is where the
    /// resolution is (an outsider's challenge excepted).
    async fn assert_whole(&self) {
        let astray: Vec<String> = sqlx::query_scalar(
            "SELECT x.t || ' ' || x.id FROM ( \
                 SELECT 'evidence' AS t, id, claim_id, owner_group_id AS g, visibility AS v \
                   FROM evidence \
                 UNION ALL SELECT 'trace', id, claim_id, owner_group_id, visibility \
                   FROM reasoning_traces \
                 UNION ALL SELECT 'record', resolution_claim_id, resolution_claim_id, \
                                  owner_group_id, visibility FROM claim_resolutions) x \
              JOIN claim_resolutions r ON r.resolution_claim_id = x.claim_id \
              JOIN claims c ON c.id = x.claim_id \
             WHERE (x.g, x.v) IS DISTINCT FROM (c.owner_group_id, c.visibility)",
        )
        .fetch_all(&self.pool)
        .await
        .expect("astray");
        assert!(astray.is_empty(), "{astray:?}");
    }

    async fn op(&self, args: &[String]) -> Run {
        let url = fixture::database_url_for(&self.pool).await;
        let out = Command::new(BIN)
            .args(args)
            .env("RUST_LOG", "warn")
            .env_remove("DATABASE_URL")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env("EPIGRAPH_OPERATOR_MAINTENANCE_DSN", &url)
            .output()
            .expect("spawn epigraph-operator");
        Run {
            code: out.status.code().unwrap_or(-1),
            out: format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }

    /// One claim-moving verb over `claims`, one claim a batch; applied when
    /// `count` is given.
    async fn mv(&self, verb: &str, claims: &[Uuid], count: Option<usize>) -> (Run, PathBuf) {
        let ids = self.dir.join(format!("{}.txt", Uuid::new_v4()));
        let list: Vec<String> = claims.iter().map(ToString::to_string).collect();
        std::fs::write(&ids, list.join("\n")).expect("ids file");
        let manifest = self.dir.join(format!("{}.jsonl", Uuid::new_v4()));
        let mut args: Vec<String> = [
            verb,
            "--claims-file",
            ids.to_str().expect("path"),
            "--operator",
            &self.operator.to_string(),
            "--manifest-out",
            manifest.to_str().expect("path"),
            "--batch-size",
            "1",
        ]
        .map(String::from)
        .to_vec();
        let (src, dst) = (self.src.to_string(), self.dst.to_string());
        match verb {
            "restrict-claims" => {
                args.extend(["--target-group", &dst, "--allow-non-world-owner"].map(String::from))
            }
            "regroup-claims" => {
                args.extend(["--source-group", &src, "--target-group", &dst].map(String::from))
            }
            _ => args.extend(["--derived", "follow-claim"].map(String::from)),
        }
        if let Some(n) = count {
            args.push("--apply".into());
            if verb != "reown-claims" {
                args.extend(["--confirm-count", &n.to_string()].map(String::from));
                args.extend(["--ruling", "test", "--reason", "test"].map(String::from));
            }
        }
        (self.op(&args).await, manifest)
    }

    async fn reverse(&self, manifest: &Path) -> Run {
        self.op(&[
            "reown-reverse",
            "--manifest",
            manifest.to_str().expect("path"),
            "--batch-size",
            "1",
            "--apply",
        ]
        .map(String::from))
            .await
    }

    /// `verb` over `listed` alone takes `with` along, to `to`; the rest of
    /// the database keeps its place, and the reversal restores every row.
    async fn there_and_back(&self, verb: &str, listed: &[Uuid], with: &[Uuid], to: &Place) {
        let before = self.everything().await;
        let all: Vec<Uuid> = listed.iter().chain(with).copied().collect();
        let (dry, _) = self.mv(verb, listed, None).await;
        assert_eq!(dry.code, 0, "{}", dry.out);
        assert!(
            dry.out.contains(&format!("RESOLUTIONS\t{}\t", with.len()))
                && dry.out.contains(&format!("{} eligible", all.len())),
            "the plan counts them: {}",
            dry.out
        );
        assert_eq!(self.everything().await, before, "a dry run writes nothing");

        let (run, manifest) = self.mv(verb, listed, Some(all.len())).await;
        assert_eq!(run.code, 0, "{}", run.out);
        assert_eq!(self.places(&all).await, vec![to.clone(); all.len()]);
        self.assert_whole().await;

        let back = self.reverse(&manifest).await;
        assert_eq!(back.code, 0, "{}", back.out);
        let after = self.everything().await;
        let gone: Vec<_> = before.iter().filter(|r| !after.contains(r)).collect();
        assert!(gone.is_empty() && before.len() == after.len(), "{gone:#?}");
    }
}

/// Restricting a claim takes its resolutions, and the one about those, into
/// the group; the reversal makes all of them public again.
#[sqlx::test(migrations = "../../migrations")]
async fn restrict_takes_the_resolutions_along_and_back(pool: PgPool) {
    let fx = seed(pool).await;
    let c = fx.claim(fx.operator, fx.src, "public", "restricted").await;
    let elsewhere = fx.claim(fx.operator, fx.src, "public", "stays").await;
    let rs = fx.disputed(c, fx.stranger, fx.operator, fx.other).await;
    let conflict = fx.conflict(c, elsewhere, elsewhere).await;
    let bystander = fx
        .disputed(elsewhere, fx.stranger, fx.other, fx.operator)
        .await;
    let with = [rs[0], rs[1], rs[2], conflict];
    let to = at(fx.dst, "group");
    fx.there_and_back("restrict-claims", &[c], &with, &to).await;
    assert_eq!(
        fx.places(&bystander).await,
        vec![at(fx.src, "public"); 3],
        "resolutions of other claims are not touched"
    );
}

/// Regrouping moves them from team to team and back.
#[sqlx::test(migrations = "../../migrations")]
async fn regroup_takes_the_resolutions_along_and_back(pool: PgPool) {
    let fx = seed(pool).await;
    let c = fx.claim(fx.operator, fx.src, "group", "regrouped").await;
    let rs = fx.disputed(c, fx.other, fx.operator, fx.other).await;
    let to = at(fx.dst, "group");
    fx.there_and_back("regroup-claims", &[c], &rs, &to).await;
}

/// A public claim's new owner is the owner of its public resolutions, whoever
/// wrote them; a conflict the claim won belongs to the loser's owner.
#[sqlx::test(migrations = "../../migrations")]
async fn reown_takes_the_public_resolutions_along_and_back(pool: PgPool) {
    let fx = seed(pool).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(fx.agent_group)
    .bind(fx.operator)
    .execute(&fx.pool)
    .await
    .expect("the operator writes in the agent's group");
    let c = fx
        .claim(fx.agent, fx.agent_group, "public", "re-owned")
        .await;
    let loser = fx.claim(fx.operator, fx.src, "public", "of the team").await;
    let rs = fx.disputed(c, fx.stranger, fx.agent, fx.operator).await;
    let won = fx.conflict(c, loser, c).await;
    let to = at(fx.own, "public");
    fx.there_and_back("reown-claims", &[c], &rs, &to).await;
    assert_eq!(fx.places(&[won]).await, [at(fx.src, "public")]);
}

/// A conflict whose two claims would end private in different groups holds
/// the claim that was to move, before anything is written; listed together
/// they both go. A resolution alone goes nowhere.
#[sqlx::test(migrations = "../../migrations")]
async fn a_conflict_is_not_split_by_a_move(pool: PgPool) {
    let fx = seed(pool).await;
    let a = fx.claim(fx.operator, fx.src, "group", "one side").await;
    let b = fx.claim(fx.operator, fx.src, "group", "other side").await;
    let free = fx.claim(fx.operator, fx.src, "group", "unrelated").await;
    let r = fx.conflict(a, b, a).await;
    let (stay, go) = (at(fx.src, "group"), at(fx.dst, "group"));

    let (run, _) = fx.mv("regroup-claims", &[a, free], Some(1)).await;
    assert_eq!(run.code, 3, "held: {}", run.out);
    assert!(run.out.contains("HELD-COUNT\tresolution\t1"), "{}", run.out);
    assert_eq!(
        fx.places(&[a, b, r, free]).await,
        [stay.clone(), stay.clone(), stay.clone(), go.clone()]
    );
    let (run, _) = fx.mv("regroup-claims", &[r], None).await;
    assert!(run.out.contains("HELD-COUNT\tresolution\t1"), "{}", run.out);
    fx.there_and_back("regroup-claims", &[a, b], &[r], &go)
        .await;
}

/// A resolution written after the run is in no manifest. The claim it settles
/// is held by the reversal, cleanly, and the rest goes back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_written_since_holds_the_reversal(pool: PgPool) {
    let fx = seed(pool).await;
    let a = fx
        .claim(fx.operator, fx.src, "group", "settled since")
        .await;
    let b = fx
        .claim(fx.operator, fx.src, "group", "nothing since")
        .await;
    let (run, manifest) = fx.mv("regroup-claims", &[a, b], Some(2)).await;
    assert_eq!(run.code, 0, "{}", run.out);
    let ch = ResolutionSubject::Challenge(fx.challenge(fx.operator, a).await);
    let since = fx
        .act(fx.operator, ch, "accepted")
        .await
        .resolution_claim_id;

    let back = fx.reverse(&manifest).await;
    assert!(back.out.contains(&format!("HELD\t{a}\t")), "{}", back.out);
    assert!(!back.out.contains("ROLLED BACK"), "{}", back.out);
    assert_eq!(
        fx.places(&[a, since, b]).await,
        [
            at(fx.dst, "group"),
            at(fx.dst, "group"),
            at(fx.src, "group")
        ]
    );

    // A restriction goes back all the same: written privately, it stays so.
    // (The challenge is from before: one written since holds the reversal, as
    // it did without resolutions.)
    let c = fx.claim(fx.operator, fx.src, "public", "restricted").await;
    let ch = ResolutionSubject::Challenge(fx.challenge(fx.operator, c).await);
    let (run, manifest) = fx.mv("restrict-claims", &[c], Some(1)).await;
    assert_eq!(run.code, 0, "{}", run.out);
    let since = fx
        .act(fx.operator, ch, "accepted")
        .await
        .resolution_claim_id;
    let back = fx.reverse(&manifest).await;
    assert_eq!(back.code, 0, "{}", back.out);
    assert_eq!(
        fx.places(&[c, since]).await,
        [at(fx.src, "public"), at(fx.dst, "group")]
    );
}

/// The same for a re-own, whose reversal is another path: the public
/// resolution would follow its claim back to the old owner.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resolution_written_since_holds_the_reversal_of_a_reown(pool: PgPool) {
    let fx = seed(pool).await;
    let a = fx
        .claim(fx.agent, fx.agent_group, "public", "settled since")
        .await;
    let b = fx
        .claim(fx.agent, fx.agent_group, "public", "nothing since")
        .await;
    let (run, manifest) = fx.mv("reown-claims", &[a, b], Some(2)).await;
    assert_eq!(run.code, 0, "{}", run.out);
    let ch = ResolutionSubject::Challenge(fx.challenge(fx.stranger, a).await);
    let since = fx
        .act(fx.operator, ch, "accepted")
        .await
        .resolution_claim_id;

    let back = fx.reverse(&manifest).await;
    assert!(
        back.out
            .contains(&format!("its resolution {since} would follow")),
        "{}",
        back.out
    );
    assert!(!back.out.contains("ROLLED BACK"), "{}", back.out);
    assert_eq!(
        fx.places(&[a, since, b]).await,
        [
            at(fx.own, "public"),
            at(fx.own, "public"),
            at(fx.agent_group, "public")
        ]
    );
}

/// Hiding evidence of a claim with resolutions hides that evidence and nothing
/// of theirs, and unhides it.
#[sqlx::test(migrations = "../../migrations")]
async fn hiding_evidence_leaves_the_resolutions_alone(pool: PgPool) {
    let fx = seed(pool).await;
    let c = fx
        .claim(fx.operator, fx.own, "public", "with a witness")
        .await;
    let rs = fx.disputed(c, fx.stranger, fx.operator, fx.operator).await;
    let witness: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, 'testimony', decode(repeat('ab', 32), 'hex'), 'a witness') RETURNING id",
    )
    .bind(c)
    .fetch_one(&fx.pool)
    .await
    .expect("evidence");
    let before = fx.everything().await;
    let ids = fx.dir.join("hide.txt");
    std::fs::write(&ids, format!("{c}\n{}\n", rs[0])).expect("ids file");
    let manifest = fx.dir.join("hide.jsonl");
    let run = fx
        .op(&[
            "hide-evidence",
            "--claims-file",
            ids.to_str().expect("path"),
            "--operator",
            &fx.operator.to_string(),
            "--hide-evidence-type",
            "testimony",
            "--apply",
            "--confirm-hide",
            "1",
            "--manifest-out",
            manifest.to_str().expect("path"),
            "--reason",
            "test",
        ]
        .map(String::from))
        .await;
    assert_eq!(run.code, 0, "{}", run.out);
    let hidden: String = sqlx::query_scalar("SELECT visibility::text FROM evidence WHERE id = $1")
        .bind(witness)
        .fetch_one(&fx.pool)
        .await
        .expect("evidence");
    assert_eq!(hidden, "group");
    fx.assert_whole().await;
    let back = fx.reverse(&manifest).await;
    assert_eq!(back.code, 0, "{}", back.out);
    assert_eq!(fx.everything().await, before);
}

/// Withdrawing a claim leaves what was decided about it; a listed resolution
/// refuses the whole run, already in the dry run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawal_leaves_the_resolutions_and_never_takes_one(pool: PgPool) {
    let fx = seed(pool).await;
    let c = fx.claim(fx.operator, fx.src, "public", "withdrawn").await;
    let rs = fx.disputed(c, fx.stranger, fx.operator, fx.other).await;
    let current = || async {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM claims WHERE id = ANY($1) AND is_current")
            .bind([&[c][..], &rs[..]].concat())
            .fetch_all(&fx.pool)
            .await
            .expect("claims")
    };
    let withdraw = |listed: Vec<Uuid>, apply: bool| {
        let ids = fx.dir.join(format!("w-{}.txt", Uuid::new_v4()));
        let text: String = listed.iter().map(|i| format!("{i}\n")).collect();
        std::fs::write(&ids, text).expect("ids file");
        let mut args = vec![
            "withdraw-claims".to_string(),
            "--claims-file".into(),
            ids.to_str().expect("path").into(),
            "--operator".into(),
            fx.operator.to_string(),
        ];
        if apply {
            let manifest = fx.dir.join("withdraw.json");
            args.extend(
                [
                    "--apply",
                    "--allow-mode-skew",
                    "--confirm-count",
                    "1",
                    "--reason",
                    "test",
                    "--ruling",
                    "test",
                    "--manifest-out",
                    manifest.to_str().expect("path"),
                ]
                .map(String::from),
            );
        }
        args
    };

    let run = fx.op(&withdraw(vec![c, rs[0]], false)).await;
    assert_ne!(run.code, 0, "{}", run.out);
    assert!(
        run.out.contains("RSV08") && run.out.contains(&rs[0].to_string()),
        "{}",
        run.out
    );
    assert_eq!(current().await.len(), 1 + rs.len());

    let run = fx.op(&withdraw(vec![c], true)).await;
    assert_eq!(run.code, 0, "{}", run.out);
    let left = current().await;
    assert_eq!(left.len(), rs.len(), "only the claim: {}", run.out);
    assert!(!left.contains(&c));
}
