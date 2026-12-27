//! A live write and a candidate that says the same (migration 417, backlog
//! d24e7189): the candidate counts for the write only when the writer could
//! decide it. Then the write is refused with its id, or converges on it in an
//! ingest; otherwise the write is a fresh live row beside it. Pinned for every
//! deduplicating writer of links and claims, on the application role.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{AgentId, Claim, TenancyDecl, TruthValue};
use epigraph_crypto::{AgentSigner, ContentHasher};
use epigraph_db::repos::edge_signature::EdgeSigningKey;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    CandidateDecision, CandidateKind, CandidateStateRepository, ClaimRepository, ConsolidateMode,
    DbError, EdgeRepository, LiveTwin, PaperRepository, RefusalKind, ScopedPool, SessionGucMode,
    SupersedeActor, SupersedeTool,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

struct World {
    pool: PgPool,
    app: ScopedPool,
    /// Writes live; owns the claims the links join.
    writer: (Uuid, Uuid),
    /// Shares no group with `writer`.
    stranger: (Uuid, Uuid),
}

async fn world(pool: PgPool) -> World {
    let app = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    World {
        app,
        writer: fixture::seed_agent_with_group(&pool, "live-writer").await,
        stranger: fixture::seed_agent_with_group(&pool, "stranger").await,
        pool,
    }
}

/// What a live write came to: the row it answered with and whether it wrote
/// it, or the candidate it was refused for.
#[derive(Debug, PartialEq)]
enum Answer {
    Row(Uuid, bool),
    Waits(Uuid),
}

fn answer(result: Result<(Uuid, bool), DbError>) -> Answer {
    match result {
        Ok((id, created)) => Answer::Row(id, created),
        Err(e) => Answer::Waits(
            e.waiting_candidate_id()
                .unwrap_or_else(|| panic!("the write failed: {e}")),
        ),
    }
}

impl World {
    async fn viewer(&self, agent: Uuid) -> Viewer {
        Viewer::resolve(&self.pool, agent).await.expect("viewer")
    }

    /// A claim row as `state`, public, owned by `group`, naming `writer` as
    /// its author whoever stored it.
    async fn claim(&self, text: &str, group: Uuid, state: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, candidate_state) \
             VALUES ($1, $2, 0.6, $3, true, 'public', $4, $5::epigraph_candidate_state) \
             RETURNING id",
        )
        .bind(text)
        .bind(&ContentHasher::hash(text.as_bytes())[..])
        .bind(self.writer.0)
        .bind(group)
        .bind(state)
        .fetch_one(&self.pool)
        .await
        .expect("seed a claim")
    }

    /// The writer's claim, and one of the world's, from which anybody may
    /// state a link of their own (migration 482).
    async fn pair(&self) -> (Uuid, Uuid) {
        let text = |end| format!("{end} {}", Uuid::new_v4());
        (
            self.claim(&text("the writer's"), self.writer.1, "committed")
                .await,
            self.claim(&text("the world's"), Uuid::nil(), "committed")
                .await,
        )
    }

    /// `b -contradicts-> a`, staged by `agent` through the shipped writer.
    async fn staged_link(&self, agent: Uuid, a: Uuid, b: Uuid) -> Uuid {
        let viewer = self.viewer(agent).await;
        let mut tx = self.app.begin_as(&viewer).await.expect("begin");
        CandidateStateRepository::arm_candidate_writes(&mut tx)
            .await
            .expect("arm");
        let id = EdgeRepository::create_signed_conn(
            &mut tx,
            None,
            b,
            "claim",
            a,
            "claim",
            "contradicts",
            None,
            None,
            None,
        )
        .await
        .expect("stage");
        tx.commit().await.expect("commit");
        assert_eq!(self.state("edges", id).await, "candidate");
        id
    }

    async fn make_private(&self, claim: Uuid) {
        sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
            .bind(claim)
            .execute(&self.pool)
            .await
            .expect("make it private");
    }

    /// `agent` rejects the candidate claim.
    async fn reject(&self, agent: Uuid, claim: Uuid) {
        let viewer = self.viewer(agent).await;
        let mut tx = self.app.begin_as(&viewer).await.expect("begin");
        let decided = CandidateStateRepository::decide_claims(
            &mut tx,
            &viewer,
            &[claim],
            CandidateDecision::Reject,
            Some("no source"),
        )
        .await
        .expect("reject the claim");
        assert_eq!(decided, [claim]);
        tx.commit().await.expect("commit");
    }

    async fn state(&self, table: &str, id: Uuid) -> String {
        sqlx::query_scalar(&format!(
            "SELECT candidate_state::text FROM {table} WHERE id = $1"
        ))
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .expect("state")
    }

    /// `agent` commits the candidate; what it is told repeats a live row.
    async fn commit(&self, agent: Uuid, kind: CandidateKind, id: Uuid) -> Vec<LiveTwin> {
        let viewer = self.viewer(agent).await;
        let mut tx = self.app.begin_as(&viewer).await.expect("begin");
        let commit = CandidateDecision::Commit;
        let decided = match kind {
            CandidateKind::Claim => {
                CandidateStateRepository::decide_claims(&mut tx, &viewer, &[id], commit, None)
                    .await
                    .expect("commit the claim")
            }
            CandidateKind::Edge => {
                CandidateStateRepository::decide_edges(&mut tx, &viewer, &[id], commit, None)
                    .await
                    .expect("commit the link")
                    .iter()
                    .map(|e| e.id)
                    .collect()
            }
        };
        assert_eq!(decided, [id]);
        let twins = CandidateStateRepository::live_twins(&mut tx, &viewer, kind, &decided)
            .await
            .expect("twins");
        tx.commit().await.expect("commit");
        twins
    }
}

const LINK_WRITERS: &[&str] = &[
    "if_not_exists",
    "symmetric_returning",
    "symmetric_oriented",
    "symmetric_row",
    "matcher",
    "unconditional",
    "including_retracted",
    "ingest",
];

/// `a -contradicts-> b` by the named writer. The one-direction writers write
/// `b -> a`, the direction [`World::staged_link`] stages.
async fn write_link(
    conn: &mut PgConnection,
    writer: &str,
    key: Option<EdgeSigningKey<'_>>,
    by: Uuid,
    a: Uuid,
    b: Uuid,
) -> Result<(Uuid, bool), DbError> {
    const REL: &str = "contradicts";
    let props = serde_json::json!({});
    match writer {
        "if_not_exists" => EdgeRepository::create_if_not_exists_signed_conn(
            conn, key, b, "claim", a, "claim", REL, None, None, None,
        )
        .await
        .map(|(row, new)| (row.id, new)),
        "symmetric_returning" => {
            EdgeRepository::create_symmetric_if_absent_returning_signed_conn(
                conn, key, a, b, "claim", REL, props,
            )
            .await
        }
        "symmetric_oriented" => EdgeRepository::create_symmetric_if_absent_oriented_signed_conn(
            conn, key, a, b, REL, props,
        )
        .await
        .map(|row| (row.edge_id, row.was_created)),
        "symmetric_row" => EdgeRepository::create_symmetric_if_absent_row_signed_conn(
            conn, key, a, b, REL, None, None, None,
        )
        .await
        .map(|(row, new)| (row.id, new)),
        "matcher" => {
            let new = EdgeRepository::create_symmetric_if_absent_signed_conn(
                &mut *conn, key, a, b, REL, props,
            )
            .await?;
            let id =
                sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1 AND target_id = $2")
                    .bind(a)
                    .bind(b)
                    .fetch_one(conn)
                    .await?;
            Ok((id, new))
        }
        "unconditional" => {
            EdgeRepository::refuse_waiting_claim_link_conn(&mut *conn, b, a, REL).await?;
            EdgeRepository::create_signed_conn(
                conn, key, b, "claim", a, "claim", REL, None, None, None,
            )
            .await
            .map(|id| (id, true))
        }
        "including_retracted" => EdgeRepository::create_if_absent_including_retracted_signed_conn(
            conn, key, b, "claim", a, "claim", REL, None, None, None,
        )
        .await
        .map(|(row, new)| (row.id, new)),
        "ingest" => EdgeRepository::create_if_absent_for_ingest_principal_signed_conn(
            conn, key, by, b, "claim", a, "claim", REL, None,
        )
        .await
        .map(|(row, new)| (row.id, new)),
        other => panic!("no writer {other}"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_waiting_link_counts_only_for_a_writer_who_could_decide_it(pool: PgPool) {
    let w = world(pool).await;
    let signer = AgentSigner::generate();
    let (writer, stranger) = (w.writer.0, w.stranger.0);
    let viewer = w.viewer(writer).await;
    for &name in LINK_WRITERS {
        for signed in [false, true] {
            let case = format!("{name}, signed {signed}");
            let key = || {
                signed.then_some(EdgeSigningKey {
                    signer: &signer,
                    signer_id: writer,
                })
            };
            let write = |a: Uuid, b: Uuid| {
                let (w, viewer, key) = (&w, &viewer, key());
                async move {
                    let mut tx = w.app.begin_as(viewer).await.expect("begin");
                    let got = answer(write_link(&mut tx, name, key, writer, a, b).await);
                    tx.commit().await.expect("commit");
                    got
                }
            };

            // Somebody else's: a fresh live link, and theirs still waits.
            let (a, b) = w.pair().await;
            let staged = w.staged_link(stranger, a, b).await;
            let Answer::Row(live, true) = write(a, b).await else {
                panic!("{case}: the live link was not written");
            };
            assert_ne!(live, staged, "{case}");
            assert_eq!(w.state("edges", live).await, "committed", "{case}");
            assert_eq!(w.state("edges", staged).await, "candidate", "{case}");
            // Its own reviewer can still commit it, and hears of the live one.
            let twins = w.commit(stranger, CandidateKind::Edge, staged).await;
            let twin = LiveTwin {
                id: staged,
                live_id: live,
            };
            assert_eq!(twins, [twin], "{case}");

            // The writer's own to decide: as before.
            let (a, b) = w.pair().await;
            let staged = w.staged_link(writer, a, b).await;
            let expected = match name {
                "including_retracted" | "ingest" => Answer::Row(staged, false),
                _ => Answer::Waits(staged),
            };
            assert_eq!(write(a, b).await, expected, "{case}");
            assert_eq!(
                w.commit(writer, CandidateKind::Edge, staged).await,
                [],
                "{case}"
            );
        }
    }
}

const CLAIM_WRITERS: &[&str] = &[
    "create",
    "ingest",
    "create_or_get",
    "team_text",
    "consolidate",
];

async fn write_claim(
    conn: &mut PgConnection,
    writer: &str,
    viewer: &Viewer,
    (agent, group): (Uuid, Uuid),
    text: &str,
) -> Result<(Uuid, bool), DbError> {
    let claim = Claim::new(
        text.to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        TruthValue::new(0.6).expect("truth"),
    );
    let decl = TenancyDecl::public(group);
    let created = match writer {
        "create" => {
            ClaimRepository::create_signed_reporting_conn(conn, &claim, decl, None, None).await
        }
        "ingest" => {
            ClaimRepository::create_signed_converging_conn(conn, &claim, decl, None, None).await
        }
        "create_or_get" => ClaimRepository::create_or_get(conn, viewer, &claim, decl).await,
        "team_text" => {
            let hash = ContentHasher::hash(text.as_bytes());
            let found = ClaimRepository::find_current_by_content_hash_and_owner(
                &mut *conn, viewer, &hash, group,
            )
            .await?;
            if let Some(id) = found {
                return Ok((id, false));
            }
            ClaimRepository::create_strict(conn, &claim, decl)
                .await
                .map(|c| (c, true))
        }
        "consolidate" => {
            let mut sources = Vec::new();
            for n in 0..2 {
                let source = Claim::new(
                    format!("source {n} of: {text}"),
                    AgentId::from_uuid(agent),
                    [0u8; 32],
                    TruthValue::new(0.6).expect("truth"),
                );
                let source = ClaimRepository::create_strict(&mut *conn, &source, decl).await?;
                sources.push(source.id.into());
            }
            return ClaimRepository::consolidate_act_conn(
                conn,
                None,
                &sources,
                text,
                0.6,
                ConsolidateMode::Abstract,
                "the same in general",
                agent,
            )
            .await
            .map(|r| (r.merged_id, !r.already_existed));
        }
        other => panic!("no writer {other}"),
    };
    created.map(|(c, new)| (c.id.into(), new))
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_waiting_claim_counts_only_for_a_writer_who_could_decide_it(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    for &name in CLAIM_WRITERS {
        let write = |text: String| {
            let (w, viewer) = (&w, &viewer);
            async move {
                let mut tx = w.app.begin_as(viewer).await.expect("begin");
                let got = answer(write_claim(&mut tx, name, viewer, w.writer, &text).await);
                tx.commit().await.expect("commit");
                got
            }
        };

        // Somebody else's, although it names this writer as its author.
        let text = format!("a stranger staged this for {name}");
        let staged = w.claim(&text, w.stranger.1, "candidate").await;
        let Answer::Row(live, true) = write(text).await else {
            panic!("{name}: the live claim was not written");
        };
        assert_ne!(live, staged, "{name}");
        assert_eq!(w.state("claims", live).await, "committed", "{name}");
        assert_eq!(w.state("claims", staged).await, "candidate", "{name}");
        let twins = w.commit(w.stranger.0, CandidateKind::Claim, staged).await;
        let twin = LiveTwin {
            id: staged,
            live_id: live,
        };
        assert_eq!(twins, [twin], "{name}");

        let text = format!("the writer staged this for {name}");
        let staged = w.claim(&text, w.writer.1, "candidate").await;
        let expected = match name {
            "ingest" => Answer::Row(staged, false),
            _ => Answer::Waits(staged),
        };
        assert_eq!(write(text).await, expected, "{name}");
        assert_eq!(
            w.commit(w.writer.0, CandidateKind::Claim, staged).await,
            [],
            "{name}"
        );
    }
}

/// The live row a commit repeats is named only to a reviewer who can read it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_twin_the_reviewer_cannot_read_is_not_named(pool: PgPool) {
    let w = world(pool).await;
    let text = "said in private too";
    let live = w.claim(text, w.writer.1, "committed").await;
    w.make_private(live).await;
    let staged = w.claim(text, w.stranger.1, "candidate").await;
    assert_eq!(
        w.commit(w.stranger.0, CandidateKind::Claim, staged).await,
        []
    );
}

/// No staged link holds a slot of the partial unique indexes on `edges`, so a
/// live link beside one never meets a conflict: every unique index but the
/// primary key covers only relationships or sources that cannot be staged.
#[sqlx::test(migrations = "../../migrations")]
async fn the_unique_edge_indexes_are_the_known_ones(pool: PgPool) {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT i.relname::text FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid \
          WHERE x.indrelid IN ('public.edges'::regclass, 'public.claims'::regclass) \
            AND x.indisunique AND NOT x.indisprimary ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("the unique indexes");
    assert_eq!(
        names,
        [
            // `alternative_of`: 042, 091.
            "edges_alternative_of_symmetric_uniq",
            // `related_to` between two workflows: 353.
            "edges_related_to_symmetric_uniq",
            // `shifted_to`: 358.
            "edges_shifted_to_pair_uniq",
            // The matcher's own links, by `properties.source`: 090, 175.
            "edges_symmetric_relationship_uniq",
        ],
        "a new unique index must leave out candidate rows, or stage_refusal must refuse what it covers"
    );
}

/// What an earlier ingest of a document recorded, asked before a new ingest of
/// it writes: a candidate comes back only to a writer who could decide it,
/// through the paper's own row and through its public twin's alike.
#[sqlx::test(migrations = "../../migrations")]
async fn a_documents_recorded_candidate_is_offered_only_to_who_could_decide_it(pool: PgPool) {
    let w = world(pool).await;
    let (agent, group) = w.writer;
    let mut papers = Vec::new();
    for visibility in ["public", "group"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO papers (doi, title, visibility, owner_group_id) \
             VALUES ('10.9999/recorded', 'A recorded paper', $1, $2) RETURNING id",
        )
        .bind(visibility)
        .bind(group)
        .fetch_one(&w.pool)
        .await
        .expect("seed a paper");
        papers.push(id);
    }
    let committed = w.claim("recorded, committed", group, "committed").await;
    // The twin is read only once it records one of the group's own private rows.
    let private = w.claim("recorded, private", group, "committed").await;
    w.make_private(private).await;
    let own = w.claim("recorded, own candidate", group, "candidate").await;
    let foreign = w
        .claim("recorded, another's candidate", w.stranger.1, "candidate")
        .await;
    for claim in [committed, private, own, foreign] {
        let mut tx = w.pool.begin().await.expect("begin");
        epigraph_db::create_ingest_written_edge_if_absent_conn(
            &mut tx,
            None,
            "ingest_document",
            agent,
            papers[0],
            "paper",
            claim,
            "claim",
            "asserts",
            None,
        )
        .await
        .expect("record");
        tx.commit().await.expect("commit");
    }

    let viewer = w.viewer(agent).await;
    let mut tx = w.app.begin_as(&viewer).await.expect("begin");
    let direct = PaperRepository::asserted_claims_conn(&mut tx, papers[0])
        .await
        .expect("the paper's own record");
    let twin = PaperRepository::public_twin_recorded_claims_conn(&mut tx, papers[1], group)
        .await
        .expect("the twin's record");
    let mut expected = [committed, private, own];
    expected.sort();
    let ids = |rows: Vec<(Uuid, Option<Vec<u8>>)>| {
        let mut ids: Vec<Uuid> = rows.into_iter().map(|r| r.0).collect();
        ids.sort();
        ids
    };
    assert_eq!(
        (ids(direct), ids(twin)),
        (expected.to_vec(), expected.to_vec())
    );
}

/// A claim saying `text` under a chosen id, as an ingest derives one.
fn claim_with_id(id: Uuid, agent: Uuid, text: &str) -> Claim {
    let mut claim = Claim::new(
        text.to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        TruthValue::new(0.6).expect("truth"),
    );
    claim.id = id.into();
    claim
}

/// `claim` by the two writers that dedup on the text alone.
async fn create_by_text(
    w: &World,
    viewer: &Viewer,
    writer: &str,
    claim: &Claim,
    decl: TenancyDecl,
) -> Answer {
    let mut tx = w.app.begin_as(viewer).await.expect("begin");
    let written = match writer {
        "create" => {
            ClaimRepository::create_signed_reporting_conn(&mut tx, claim, decl, None, None).await
        }
        "ingest" => {
            ClaimRepository::create_signed_converging_conn(&mut tx, claim, decl, None, None).await
        }
        other => panic!("no writer {other}"),
    };
    let got = answer(written.map(|(c, new)| (c.id.into(), new)));
    tx.commit().await.expect("commit");
    got
}

/// A write that a committed row answers is not held up by a candidate, even
/// one that is older, or that holds the id the write would take.
#[sqlx::test(migrations = "../../migrations")]
async fn a_committed_claim_answers_before_a_waiting_one(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    for name in ["create", "ingest", "create_or_get", "team_text"] {
        let text = format!("waiting, then live, for {name}");
        w.claim(&text, w.writer.1, "candidate").await;
        let live = w.claim(&text, w.writer.1, "committed").await;
        let mut tx = w.app.begin_as(&viewer).await.expect("begin");
        let got = answer(write_claim(&mut tx, name, &viewer, w.writer, &text).await);
        assert_eq!(got, Answer::Row(live, false), "{name}");
    }
    for name in ["create", "ingest"] {
        let text = format!("waiting under the id, for {name}");
        let staged = w.claim(&text, w.writer.1, "candidate").await;
        let live = w.claim(&text, w.writer.1, "committed").await;
        let claim = claim_with_id(staged, w.writer.0, &text);
        let decl = TenancyDecl::public(w.writer.1);
        assert_eq!(
            create_by_text(&w, &viewer, name, &claim, decl).await,
            Answer::Row(live, false),
            "{name}"
        );
    }
}

/// Which row of the text is current comes first: a retired claim, though
/// committed, does not answer for a waiting one, which is refused with its id
/// (or converged on by an ingest) instead of a retired claim being handed back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_waiting_claim_answers_before_a_retired_one(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    for &name in CLAIM_WRITERS {
        if name == "team_text" {
            // It asks for current rows only.
            continue;
        }
        let text = format!("retired, then waiting, for {name}");
        let retired = w.claim(&text, w.writer.1, "committed").await;
        sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
            .bind(retired)
            .execute(&w.pool)
            .await
            .expect("retire");
        let staged = w.claim(&text, w.writer.1, "candidate").await;
        let expected = match name {
            "ingest" => Answer::Row(staged, false),
            _ => Answer::Waits(staged),
        };
        let mut tx = w.app.begin_as(&viewer).await.expect("begin");
        let got = answer(write_claim(&mut tx, name, &viewer, w.writer, &text).await);
        assert_eq!(got, expected, "{name}");
    }
}

/// An id derived from the text can be held by a row the write does not count:
/// one that was rejected, or another group's candidate. The write goes in
/// under an id of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn an_id_held_by_a_row_that_does_not_count_gives_a_fresh_live_row(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    for name in ["create", "ingest"] {
        for held_by in ["rejected", "foreign"] {
            let text = format!("{held_by} under the id, for {name}");
            let held = if held_by == "rejected" {
                let id = w.claim(&text, w.writer.1, "candidate").await;
                w.reject(w.writer.0, id).await;
                id
            } else {
                w.claim(&text, w.stranger.1, "candidate").await
            };
            let before = w.state("claims", held).await;
            let claim = claim_with_id(held, w.writer.0, &text);
            let decl = TenancyDecl::public(w.writer.1);
            let Answer::Row(live, true) = create_by_text(&w, &viewer, name, &claim, decl).await
            else {
                panic!("{name}, {held_by}: the live claim was not written");
            };
            assert_ne!(live, held, "{name}, {held_by}");
            assert_eq!(w.state("claims", live).await, "committed");
            assert_eq!(w.state("claims", held).await, before);
        }
    }
}

/// A public write does not resolve to a private row, waiting or not; a write
/// into the private row's own group does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_write_passes_its_writers_private_candidate(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    for name in ["create", "ingest"] {
        let text = format!("waiting in private, for {name}");
        let staged = w.claim(&text, w.writer.1, "candidate").await;
        w.make_private(staged).await;
        let claim = claim_with_id(Uuid::new_v4(), w.writer.0, &text);

        let private = TenancyDecl::group(w.writer.1);
        let expected = match name {
            "ingest" => Answer::Row(staged, false),
            _ => Answer::Waits(staged),
        };
        assert_eq!(
            create_by_text(&w, &viewer, name, &claim, private).await,
            expected,
            "{name}"
        );
        let public = TenancyDecl::public(w.writer.1);
        assert_eq!(
            create_by_text(&w, &viewer, name, &claim, public).await,
            Answer::Row(claim.id.into(), true),
            "{name}"
        );
    }
}

/// An ingest locks the texts its creates will insert: one whose only row does
/// not count for the write is locked, one a create resolves to is not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_text_is_locked_when_its_only_row_does_not_count(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    let rejected = w.claim("lock: rejected", w.writer.1, "candidate").await;
    w.reject(w.writer.0, rejected).await;
    w.claim("lock: foreign", w.stranger.1, "candidate").await;
    w.claim("lock: own", w.writer.1, "candidate").await;
    w.claim("lock: live", w.writer.1, "committed").await;
    let private = w.claim("lock: private", w.writer.1, "candidate").await;
    w.make_private(private).await;
    for (text, locks) in [
        ("lock: rejected", 1),
        ("lock: foreign", 1),
        ("lock: private", 1),
        ("lock: own", 0),
        ("lock: live", 0),
    ] {
        let new_claim = (
            None,
            ContentHasher::hash(text.as_bytes()).to_vec(),
            w.writer.0,
        );
        let mut tx = w.app.begin_as(&viewer).await.expect("begin");
        let taken = ClaimRepository::lock_new_claims(
            &mut tx,
            &[new_claim],
            TenancyDecl::public(w.writer.1),
        )
        .await
        .expect("lock");
        assert_eq!(taken, locks, "{text}");
    }
}

/// A workflow step whose id is held by a row its writer cannot read is linked
/// to a row of the same text: a committed one, else a candidate the writer
/// could decide, else a fresh one.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_ids_twin_is_one_that_counts_for_the_writer(pool: PgPool) {
    let w = world(pool).await;
    let viewer = w.viewer(w.writer.0).await;
    let held = w.claim("held elsewhere", w.stranger.1, "committed").await;
    w.make_private(held).await;
    let write_at = |id: Uuid, text: &'static str| {
        let (w, viewer) = (&w, &viewer);
        async move {
            let mut tx = w.app.begin_as(viewer).await.expect("begin");
            let out = ClaimRepository::create_with_id_or_readable_twin_conn(
                &mut tx,
                id,
                text,
                &ContentHasher::hash(text.as_bytes()),
                w.writer.0,
                TruthValue::new(0.6).expect("truth"),
                &[],
                TenancyDecl::public(w.writer.1),
                None,
            )
            .await
            .expect("write");
            tx.commit().await.expect("commit");
            out
        }
    };
    let write = |text| write_at(held, text);

    let foreign = w.claim("twin: foreign", w.stranger.1, "candidate").await;
    let rejected = w.claim("twin: rejected", w.writer.1, "candidate").await;
    w.reject(w.writer.0, rejected).await;
    for (text, passed) in [("twin: foreign", foreign), ("twin: rejected", rejected)] {
        let (id, inserted) = write(text).await;
        assert!(inserted && id != passed && id != held, "{text}: {id}");
        assert_eq!(w.state("claims", id).await, "committed", "{text}");
    }

    let own = w.claim("twin: own", w.writer.1, "candidate").await;
    assert_eq!(write("twin: own").await, (own, false));
    let live = w.claim("twin: own", w.writer.1, "committed").await;
    assert_eq!(write("twin: own").await, (live, false));

    let retired = w.claim("twin: retired", w.writer.1, "committed").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&w.pool)
        .await
        .expect("retire");
    let own = w.claim("twin: retired", w.writer.1, "candidate").await;
    assert_eq!(write("twin: retired").await, (own, false));

    // The row at the id itself counts by the same rule.
    let foreign = w
        .claim("at the id: foreign", w.stranger.1, "candidate")
        .await;
    let rejected = w
        .claim("at the id: rejected", w.writer.1, "candidate")
        .await;
    w.reject(w.writer.0, rejected).await;
    for (at, text) in [
        (foreign, "at the id: foreign"),
        (rejected, "at the id: rejected"),
    ] {
        let (id, inserted) = write_at(at, text).await;
        assert!(inserted && id != at, "{text}: {id}");
        assert_eq!(w.state("claims", id).await, "committed", "{text}");
        assert_eq!(write_at(at, text).await, (id, false), "{text}, again");
    }
    let own = w.claim("at the id: own", w.writer.1, "candidate").await;
    assert_eq!(write_at(own, "at the id: own").await, (own, false));
}

/// Every act that supersedes a claim or consolidates several.
const RETIRING_ACTS: &[&str] = &[
    "supersede",
    "evolve_step",
    "merge",
    "abstract",
    "identity: a duplicate",
    "identity: the survivor",
];

/// Runs `act` on `claim`, with the committed `other` where it takes two.
async fn retire(
    conn: &mut PgConnection,
    act: &str,
    agent: Uuid,
    claim: Uuid,
    other: Uuid,
) -> Result<(), DbError> {
    let text = format!("in place of {claim}");
    let truth = TruthValue::new(0.6).expect("truth");
    let consolidate = |mode| (vec![other, claim], mode);
    let (sources, mode) = match act {
        "supersede" => {
            let actor = SupersedeActor::new(agent, SupersedeTool::SupersedeClaim);
            return ClaimRepository::supersede_act_conn(
                conn,
                None,
                claim.into(),
                &text,
                truth,
                "a better text",
                actor,
            )
            .await
            .map(drop);
        }
        "evolve_step" => {
            return ClaimRepository::evolve_step_conn(
                conn,
                None,
                claim.into(),
                &text,
                "supersedes",
                None,
                2,
                agent,
            )
            .await
            .map(drop);
        }
        "identity: a duplicate" => {
            return ClaimRepository::lock_dedup_sources_conn(conn, &[claim], other).await;
        }
        "identity: the survivor" => {
            return ClaimRepository::lock_dedup_sources_conn(conn, &[other], claim).await;
        }
        "merge" => consolidate(ConsolidateMode::Merge),
        "abstract" => consolidate(ConsolidateMode::Abstract),
        other => panic!("no act {other}"),
    };
    ClaimRepository::consolidate_act_conn(conn, None, &sources, &text, 0.6, mode, "one text", agent)
        .await
        .map(drop)
}

/// A claim that waits for review, or was rejected in review, is not superseded
/// or consolidated by anybody, its owner's writer included: the act is refused,
/// names the claim and writes nothing. Once committed, the same act goes
/// through. A `revises` branch supersedes nothing and is not refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_is_not_committed_is_not_superseded_or_consolidated(pool: PgPool) {
    let w = world(pool).await;
    let (agent, group) = w.writer;
    let viewer = w.viewer(agent).await;
    let count = || async {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "SELECT count(*), count(*) FILTER (WHERE is_current), \
                    (SELECT count(*) FROM edges) FROM claims",
        )
        .fetch_one(&w.pool)
        .await
        .expect("count")
    };
    for &act in RETIRING_ACTS {
        let other = w.claim(&format!("beside: {act}"), group, "committed").await;
        let waiting = w
            .claim(&format!("waiting: {act}"), group, "candidate")
            .await;
        let rejected = w
            .claim(&format!("rejected: {act}"), group, "candidate")
            .await;
        w.reject(agent, rejected).await;
        let before = count().await;
        for claim in [waiting, rejected] {
            let mut tx = w.app.begin_as(&viewer).await.expect("begin");
            let refused = retire(&mut tx, act, agent, claim, other)
                .await
                .expect_err(act);
            // Even a commit leaves everything as it was.
            tx.commit().await.expect("commit");
            let DbError::Refused { kind, message } = &refused else {
                panic!("{act}: {refused:?}");
            };
            assert_eq!(*kind, RefusalKind::State, "{act}: {message}");
            assert!(message.contains(&claim.to_string()), "{act}: {message}");
            let expected = (claim == waiting).then_some(waiting);
            assert_eq!(refused.waiting_candidate_id(), expected, "{act}: {message}");
            let said = message.contains("was rejected in review");
            assert_eq!(said, claim == rejected, "{act}: {message}");
        }
        assert_eq!(count().await, before, "{act}");

        w.commit(agent, CandidateKind::Claim, waiting).await;
        let mut tx = w.app.begin_as(&viewer).await.expect("begin");
        retire(&mut tx, act, agent, waiting, other)
            .await
            .unwrap_or_else(|e| panic!("{act}, once committed: {e}"));
    }

    let step = w.claim("a waiting step", group, "candidate").await;
    let mut tx = w.app.begin_as(&viewer).await.expect("begin");
    ClaimRepository::evolve_step_conn(
        &mut tx,
        None,
        step.into(),
        "a branch beside it",
        "revises",
        None,
        2,
        agent,
    )
    .await
    .expect("a branch retires nothing");
}

/// Marking a duplicate and retracting retire a claim in favour of another, so
/// they keep the same rule: the claim that stays has to be committed, and one
/// that waits for review is decided first. A rejected claim may be retired in
/// favour of a committed one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_is_marked_or_retracted_only_in_favour_of_a_committed_one(pool: PgPool) {
    async fn put_aside(
        conn: &mut PgConnection,
        act: &str,
        claim: Uuid,
        for_claim: Uuid,
    ) -> Result<(), DbError> {
        match act {
            "mark" => {
                ClaimRepository::mark_duplicate_act_conn(conn, claim.into(), for_claim.into())
                    .await
                    .map(drop)
            }
            "retract" => ClaimRepository::retract_act_conn(
                conn,
                None,
                claim.into(),
                for_claim.into(),
                "retract_claim",
                "it was wrong",
            )
            .await
            .map(drop),
            other => panic!("no act {other}"),
        }
    }
    let w = world(pool).await;
    let (agent, group) = w.writer;
    let viewer = w.viewer(agent).await;
    let current = |id: Uuid| {
        sqlx::query_scalar::<_, bool>("SELECT is_current FROM claims WHERE id = $1")
            .bind(id)
            .fetch_one(&w.pool)
    };
    for act in ["mark", "retract"] {
        let live = w.claim(&format!("live: {act}"), group, "committed").await;
        let waiting = w
            .claim(&format!("waiting: {act}"), group, "candidate")
            .await;
        let rejected = w
            .claim(&format!("rejected: {act}"), group, "candidate")
            .await;
        w.reject(agent, rejected).await;

        for (claim, for_claim) in [(live, waiting), (live, rejected), (waiting, live)] {
            let named = if claim == live { for_claim } else { claim };
            let mut tx = w.app.begin_as(&viewer).await.expect("begin");
            let refused = put_aside(&mut tx, act, claim, for_claim)
                .await
                .expect_err(act);
            tx.commit().await.expect("commit");
            let DbError::Refused { kind, message } = &refused else {
                panic!("{act}: {refused:?}");
            };
            assert_eq!(*kind, RefusalKind::State, "{act}: {message}");
            assert!(message.contains(&named.to_string()), "{act}: {message}");
            let expected = (named == waiting).then_some(waiting);
            assert_eq!(refused.waiting_candidate_id(), expected, "{act}: {message}");
            assert!(current(claim).await.expect("read"), "{act}: {message}");
        }

        w.commit(agent, CandidateKind::Claim, waiting).await;
        for (claim, for_claim) in [(rejected, live), (live, waiting)] {
            let mut tx = w.app.begin_as(&viewer).await.expect("begin");
            put_aside(&mut tx, act, claim, for_claim)
                .await
                .unwrap_or_else(|e| panic!("{act}: {e}"));
            tx.commit().await.expect("commit");
            assert!(!current(claim).await.expect("read"), "{act}");
        }
    }
}
