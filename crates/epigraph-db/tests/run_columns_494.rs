//! Migration 494 (backlog 4e639884): an `experiments` row describes a run, a
//! run may have no hypothesis, and what a run says about its conditions,
//! people and outcome is recorded revision by revision in `provenance_log`.
//!
//! Every session under test is the APPLICATION role with a real stamp; the
//! harness superuser seeds, re-tenants and reads back.
//!
//! # Verified to fail
//!
//! See each test's `Mutation:` line: the change to 494 or to `repos/run.rs`
//! that turns it red.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    ChainFault, CreatedRun, NewRun, RevisedRun, RunChain, RunFields, RunRecording, RunRepository,
    RunRevision, ScopedPool, SessionGucMode, WriteCredential,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

struct World {
    scoped: ScopedPool,
    member: Viewer,
    stranger: Viewer,
    author: Uuid,
    group: Uuid,
    stranger_id: Uuid,
    stranger_group: Uuid,
    private_hypothesis: Uuid,
    public_hypothesis: Uuid,
    client: Uuid,
    signer: AgentSigner,
    signer_id: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (author, group) = fixture::seed_human_operator(pool, "run-member").await;
    let (stranger_id, stranger_group) = fixture::seed_agent_with_group(pool, "run-stranger").await;
    let private_hypothesis = fixture::seed_group_claim(pool, author, group, "run private").await;
    let public_hypothesis = fixture::seed_group_claim(pool, author, group, "run public").await;
    set_claim_visibility(pool, public_hypothesis, "public").await;
    let signer = AgentSigner::from_bytes(&[0x37; 32]).expect("signer");
    let (signer_id, _) = fixture::seed_agent_with_group(pool, "run-signer").await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(signer_id)
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the signer's key");
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $2, 'run-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .bind(client.to_string())
    .execute(pool)
    .await
    .expect("an oauth client");
    let url = fixture::database_url_for(pool).await;
    World {
        scoped: ScopedPool::connect_downgraded_for_tests(
            &url,
            SessionGucMode::Session,
            "epigraph_app",
        )
        .await
        .expect("app-role ScopedPool"),
        member: Viewer::resolve(pool, author).await.expect("member viewer"),
        stranger: Viewer::resolve(pool, stranger_id)
            .await
            .expect("stranger viewer"),
        author,
        group,
        stranger_id,
        stranger_group,
        private_hypothesis,
        public_hypothesis,
        client,
        signer,
        signer_id,
    }
}

impl World {
    fn by(&self, author: Uuid) -> RunRecording<'_> {
        RunRecording {
            author,
            reason: None,
            key: Some(EdgeSigningKey {
                signer: &self.signer,
                signer_id: self.signer_id,
            }),
            credential: WriteCredential {
                client_id: self.client,
                principal_id: self.client,
                token_jti: Uuid::nil(),
                scopes: &[],
            },
        }
    }
}

/// Set a claim's visibility on the harness superuser, as a maintenance
/// re-tenant does (a widening through the declassification switch 238 reads).
async fn set_claim_visibility(pool: &PgPool, claim: Uuid, visibility: &str) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query("UPDATE claims SET visibility = $2 WHERE id = $1")
        .bind(claim)
        .bind(visibility)
        .execute(&mut *tx)
        .await
        .expect("re-tenant the claim");
    tx.commit().await.expect("commit");
}

fn on(hypothesis: Uuid) -> NewRun<'static> {
    NewRun {
        hypothesis_id: Some(hypothesis),
        kind: "synthesis",
        parent_run_id: None,
        idempotency_key: None,
        tenancy: None,
    }
}

fn alone(group: Uuid, visibility: &'static str) -> NewRun<'static> {
    NewRun {
        hypothesis_id: None,
        tenancy: Some((group, visibility)),
        ..on(Uuid::nil())
    }
}

fn conditions(v: Value) -> RunFields {
    RunFields {
        conditions: Some(v),
        ..RunFields::default()
    }
}

fn code(e: &epigraph_db::DbError) -> String {
    let source = match e {
        epigraph_db::DbError::QueryFailed { source } => source,
        epigraph_db::DbError::ForeignKeyViolation { .. } => return "23503".to_string(),
        other => panic!("a database refusal, got {other:?}"),
    };
    sql_code(source)
}

fn sql_code(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
        .unwrap_or_else(|| e.to_string())
}

/// Create on `viewer`'s own stamped transaction and commit.
async fn create(
    w: &World,
    viewer: &Viewer,
    run: &NewRun<'_>,
    fields: &RunFields,
) -> Result<CreatedRun, epigraph_db::DbError> {
    let author = viewer.principal().expect("principal");
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let out = RunRepository::create_conn(&mut tx, run, fields, &w.by(author)).await?;
    tx.commit().await.expect("commit");
    Ok(out)
}

async fn created(w: &World, run: &NewRun<'_>, fields: &RunFields) -> Uuid {
    match create(w, &w.member, run, fields).await {
        Ok(CreatedRun::Created(id)) => id,
        other => panic!("the member creates the run: {other:?}"),
    }
}

async fn revise(
    w: &World,
    viewer: &Viewer,
    id: Uuid,
    expected: i32,
    fields: RunFields,
) -> Result<Option<RevisedRun>, epigraph_db::DbError> {
    let author = viewer.principal().expect("principal");
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let out = RunRepository::revise_conn(&mut tx, id, expected, |_| fields, &w.by(author)).await?;
    tx.commit().await.expect("commit");
    Ok(out)
}

async fn revisions(w: &World, viewer: &Viewer, id: Uuid) -> Vec<RunRevision> {
    page(w, viewer, id, 0, 100).await.0
}

async fn page(
    w: &World,
    viewer: &Viewer,
    id: Uuid,
    after: i32,
    limit: i64,
) -> (Vec<RunRevision>, Option<RunChain>) {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let out = RunRepository::revisions_conn(&mut read, viewer, id, after, limit)
        .await
        .expect("revisions");
    read.commit().await.expect("close read");
    out
}

async fn reads(w: &World, viewer: &Viewer, id: Uuid) -> Option<epigraph_db::RunRow> {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let out = RunRepository::get(&mut *read, viewer, id)
        .await
        .expect("get");
    read.commit().await.expect("close read");
    out
}

/// A create and two revisions are three signed records, chained, whole and
/// verifiable; a number is recorded as the database holds it.
///
/// Mutation: `revision_digest` over `serde_json::to_string(&record)` fails
/// `content_matches` (key order); signing as `SignedEntity::Edge` fails
/// `signature_valid`.
#[sqlx::test(migrations = "../../migrations")]
async fn every_revision_is_recorded_signed_and_verifies(pool: PgPool) {
    let w = world(&pool).await;
    let first = conditions(json!({
        "temperature": {"value": 1.0e-7, "unit": "K"},
        "pressure": {"value": 123_456_789.123_456_78_f64, "unit": "Pa"},
        "cycles": {"value": 1e22, "unit": "1"},
    }));
    let id = created(&w, &on(w.private_hypothesis), &first).await;
    let second = RunFields {
        operator_agent_ids: Some(vec![w.author, w.stranger_id]),
        controller_agent_id: Some(w.author),
        ..first.clone()
    };
    assert_eq!(
        revise(&w, &w.member, id, 1, second.clone()).await.unwrap(),
        Some(RevisedRun::Revised(2))
    );
    let third = RunFields {
        outcome: Some("melted".into()),
        outcome_details: Some(json!({"yield": 0.1})),
        ..second
    };
    assert_eq!(
        revise(&w, &w.member, id, 2, third.clone()).await.unwrap(),
        Some(RevisedRun::Revised(3))
    );

    let row = reads(&w, &w.member, id).await.expect("readable");
    assert_eq!((row.revision, row.fields()), (3, third));
    let all = revisions(&w, &w.member, id).await;
    assert_eq!(
        all.iter()
            .map(|r| (
                r.revision,
                r.content_matches,
                r.signature_valid,
                r.matches_run
            ))
            .collect::<Vec<_>>(),
        vec![
            (1, true, true, None),
            (2, true, true, None),
            (3, true, true, Some(true))
        ]
    );
    assert_eq!(
        all[0].record["fields"]["conditions"],
        first.conditions.unwrap()
    );
    assert_eq!(all[0].record["previous_hash"], Value::Null);
    for pair in all.windows(2) {
        assert_eq!(
            pair[1].record["previous_hash"],
            json!(hex::encode(&pair[0].content_hash)),
            "each record names the one before it"
        );
    }
    assert_eq!(row.revision_hash, Some(all[2].content_hash.clone()));
}

/// An unsigned instance records revisions too, reported as unsigned; a changed
/// column, a changed record and a signature by a key that is not the signer's
/// each show.
///
/// Mutation: `matches_run` without its `fields` comparison, and
/// `signature_valid` read from the presence of a signature, each fail here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_that_was_altered_does_not_verify(pool: PgPool) {
    let w = world(&pool).await;
    let id = created(&w, &on(w.private_hypothesis), &conditions(json!({"t": 1}))).await;

    // The owner of the tables edits both halves, past every trigger.
    let mut conn = pool.acquire().await.expect("acquire");
    let bypass = |sql: &'static str| {
        format!(
            "SET session_replication_role = replica; {sql} SET session_replication_role = origin;"
        )
    };
    sqlx::raw_sql(&bypass("UPDATE experiments SET conditions = '{\"t\": 2}';"))
        .execute(&mut *conn)
        .await
        .expect("edit the row");
    let r = revisions(&w, &w.member, id).await.remove(0);
    assert_eq!(
        (r.content_matches, r.signature_valid, r.matches_run),
        (true, true, Some(false)),
        "the row no longer is what was recorded"
    );
    sqlx::raw_sql(&bypass(
        "UPDATE provenance_log SET patch_payload = \
             jsonb_set(patch_payload, '{fields,conditions,t}', '2') \
          WHERE record_type = 'experiment';",
    ))
    .execute(&mut *conn)
    .await
    .expect("edit the record");
    let r = revisions(&w, &w.member, id).await.remove(0);
    assert_eq!(
        (r.content_matches, r.signature_valid, r.matches_run),
        (false, true, Some(true)),
        "the record no longer is what was hashed"
    );

    let author = w.author;
    let other = AgentSigner::from_bytes(&[0x38; 32]).expect("signer");
    let mut found = Vec::new();
    for key in [
        None,
        Some(EdgeSigningKey {
            signer: &other,
            signer_id: w.signer_id,
        }),
    ] {
        let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
        let by = RunRecording {
            key,
            ..w.by(author)
        };
        let CreatedRun::Created(id) = RunRepository::create_conn(
            &mut tx,
            &on(w.private_hypothesis),
            &RunFields::default(),
            &by,
        )
        .await
        .expect("create") else {
            panic!("created")
        };
        tx.commit().await.expect("commit");
        let r = revisions(&w, &w.member, id).await.remove(0);
        found.push((r.signature.is_some(), r.signature_valid, r.content_matches));
    }
    assert_eq!(found, vec![(false, false, true), (true, false, true)]);
}

/// What the owner of the tables does to a run's records past every trigger
/// shows in the chain, on every page, and hides no record. The last case is
/// the documented limit: a last record removed with the run set back.
///
/// Mutation: `check_chain` without any one of its four checks, or called with
/// the page's records, fails a case.
#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_chain_is_told_and_no_record_is_hidden(pool: PgPool) {
    use ChainFault::{NotTheRunsHash, PastTheRun, PreviousHash};
    const LOG: &str = "record_type = 'experiment' AND record_id = '{id}' \
                       AND patch_payload ->> 'revision'";
    /// Name, SQL, the answer's status, faults and unseen, records left.
    type Case = (
        &'static str,
        String,
        &'static str,
        Vec<(i32, ChainFault)>,
        Vec<(i32, i32)>,
        usize,
    );
    let w = world(&pool).await;
    let set_back = "UPDATE experiments SET revision = 2, revision_hash = \
                    (SELECT content_hash FROM provenance_log WHERE";
    let cases: [Case; 7] = [
        ("untouched", String::new(), "unbroken", vec![], vec![], 3),
        (
            "a middle record removed",
            format!("DELETE FROM provenance_log WHERE {LOG} = '2';"),
            "incomplete",
            vec![],
            vec![(2, 2)],
            2,
        ),
        (
            "the last record removed",
            format!("DELETE FROM provenance_log WHERE {LOG} = '3';"),
            "incomplete",
            vec![],
            vec![(3, 3)],
            2,
        ),
        (
            "a previous hash changed",
            format!(
                "UPDATE provenance_log SET patch_payload = \
                 jsonb_set(patch_payload, '{{previous_hash}}', '\"00\"') WHERE {LOG} = '3';"
            ),
            "broken",
            vec![(3, PreviousHash)],
            vec![],
            3,
        ),
        (
            "a record's hash changed",
            format!(
                "UPDATE provenance_log SET content_hash = decode(repeat('ab', 32), 'hex') \
                 WHERE {LOG} = '2';"
            ),
            "broken",
            vec![(3, PreviousHash)],
            vec![],
            3,
        ),
        (
            "the run's revision lowered",
            "UPDATE experiments SET revision = 2 WHERE id = '{id}';".to_owned(),
            "broken",
            vec![(2, NotTheRunsHash), (3, PastTheRun)],
            vec![],
            3,
        ),
        (
            "the last record removed and the run set back",
            format!(
                "DELETE FROM provenance_log WHERE {LOG} = '3'; \
                 {set_back} {LOG} = '2') WHERE id = '{{id}}';"
            ),
            "unbroken",
            vec![],
            vec![],
            2,
        ),
    ];
    for (name, sql, status, faults, unseen, left) in cases {
        let id = created(&w, &on(w.private_hypothesis), &RunFields::default()).await;
        for n in 1..=2 {
            revise(&w, &w.member, id, n, conditions(json!({"n": n})))
                .await
                .expect("revise");
        }
        sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; {} \
             SET session_replication_role = origin;",
            sql.replace("{id}", &id.to_string())
        ))
        .execute(&pool)
        .await
        .expect(name);

        let (records, chain) = page(&w, &w.member, id, 0, 100).await;
        assert_eq!(records.len(), left, "{name}");
        let chain = chain.expect(name);
        assert_eq!(chain.status(), status, "{name}: {chain:?}");
        assert_eq!((&chain.faults, &chain.unseen), (&faults, &unseen), "{name}");
        let (one, same) = page(&w, &w.member, id, 1, 1).await;
        assert_eq!((one.len(), same), (1, Some(chain)), "{name}: a page");
        assert_eq!(page(&w, &w.stranger, id, 0, 100).await.1, None, "{name}");
    }
}

/// The database keeps the row and its records together: no revised column
/// moves without the next revision, no revision without its record, no record
/// that is not the run's current revision.
///
/// Mutation: dropping `experiments_run_guard`, `experiments_revision_recorded`
/// or `provenance_log_run_revision_guard` each turns one arm red.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revision_and_its_record_land_together_or_not_at_all(pool: PgPool) {
    let w = world(&pool).await;
    let parent = created(&w, &on(w.public_hypothesis), &RunFields::default()).await;
    let run = NewRun {
        idempotency_key: Some("k"),
        ..on(w.private_hypothesis)
    };
    let id = created(&w, &run, &conditions(json!({"t": 1}))).await;

    for (sql, want) in [
        ("UPDATE experiments SET conditions = '{\"t\": 2}' WHERE id = $1", "RUN05"),
        ("UPDATE experiments SET outcome = 'fine' WHERE id = $1", "RUN05"),
        ("UPDATE experiments SET operator_agent_ids = NULL, revision_signature = NULL, \
                 revision_signer_id = NULL WHERE id = $1", "RUN05"),
        ("UPDATE experiments SET revision = 3 WHERE id = $1", "RUN06"),
        ("UPDATE experiments SET kind = 'analysis' WHERE id = $1", "RUN04"),
        ("UPDATE experiments SET idempotency_key = 'other' WHERE id = $1", "RUN04"),
        ("INSERT INTO provenance_log (record_type, record_id, action, submitted_by, principal_id, \
                 authorization_type, authorization_chain, content_hash, provenance_sig, token_jti, \
                 scopes_used, patch_payload) \
          SELECT record_type, record_id, action, submitted_by, principal_id, authorization_type, \
                 authorization_chain, '\\x00', provenance_sig, token_jti, scopes_used, \
                 jsonb_set(patch_payload, '{revision}', '2') \
            FROM provenance_log WHERE record_type = 'experiment' AND record_id = $1", "RUN07"),
    ] {
        let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
        let e = sqlx::query(sql)
            .bind(id)
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert!(e.to_string().contains(want), "{sql}: {e}");
    }
    let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
    let e = sqlx::query("UPDATE experiments SET parent_run_id = $2 WHERE id = $1")
        .bind(id)
        .bind(parent)
        .execute(&mut *tx)
        .await
        .expect_err("re-parented");
    assert!(e.to_string().contains("RUN04"), "{e}");
    drop(tx);

    // The next revision without its record is refused at COMMIT.
    let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
    sqlx::query(
        "UPDATE experiments SET revision = 2, conditions = '{\"t\": 2}', \
                revision_hash = decode(repeat('00', 32), 'hex') WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("the statement itself is a next revision");
    let e = tx.commit().await.expect_err("no record");
    assert!(e.to_string().contains("RUN08"), "{e}");

    // Status and times still change on their own.
    let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
    assert!(epigraph_db::ExperimentRepository::start(&mut *tx, id)
        .await
        .expect("start"));
    tx.commit().await.expect("commit");
    let r = revisions(&w, &w.member, id).await;
    assert_eq!((r.len(), r[0].matches_run), (1, Some(true)));
}

/// A reader of a public run cannot revise it, nor write a record about it.
///
/// Mutation: `provenance_log_run_revision_guard` dropped admits the forged
/// record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_records_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let id = created(&w, &on(w.public_hypothesis), &RunFields::default()).await;
    assert!(reads(&w, &w.stranger, id).await.is_some(), "calibration");
    let e = revise(&w, &w.stranger, id, 1, conditions(json!({"t": 9})))
        .await
        .expect_err("a non-writer revises nothing");
    assert_eq!(code(&e), "42501");
    let mut tx = w.scoped.begin_as(&w.stranger).await.expect("stamped tx");
    let e = epigraph_db::ProvenanceRepository::append_conn(
        &mut tx,
        "experiment",
        id,
        "revise",
        w.client,
        w.client,
        &[],
        "auto_policy",
        &[0; 32],
        &[],
        Uuid::nil(),
        &[],
        Some(&json!({"revision": 2})),
    )
    .await
    .expect_err("a forged record");
    assert_eq!(code(&e), "55000");
    assert_eq!(revisions(&w, &w.stranger, id).await.len(), 1);
}

/// A run without a hypothesis is gated on the pair its writer states.
///
/// Mutation: the stamp's RUN01 arm replaced by a default of
/// `('public', <the writer's group>)` fails the first arm; the experiment's row
/// policy dropped fails the reads.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_without_a_hypothesis_is_gated_on_its_own_pair(pool: PgPool) {
    let w = world(&pool).await;
    let none = NewRun {
        tenancy: None,
        ..alone(w.group, "group")
    };
    let e = create(&w, &w.member, &none, &RunFields::default())
        .await
        .expect_err("no pair stated");
    assert_eq!(code(&e), "23502");
    assert!(format!("{e:?}").contains("RUN01"), "{e:?}");

    let private = created(&w, &alone(w.group, "group"), &conditions(json!({"t": 1}))).await;
    let public = created(&w, &alone(w.group, "public"), &RunFields::default()).await;
    assert!(reads(&w, &w.member, private).await.is_some());
    assert!(reads(&w, &w.stranger, private).await.is_none());
    assert!(revisions(&w, &w.stranger, private).await.is_empty());
    assert!(reads(&w, &w.stranger, public).await.is_some());

    let e = create(
        &w,
        &w.stranger,
        &alone(w.group, "group"),
        &RunFields::default(),
    )
    .await
    .expect_err("another group's run");
    assert_eq!(code(&e), "42501");

    // The loop's gate: the run's own pair and group.
    for (viewer, id, want) in [
        (&w.member, private, Some((None, w.group))),
        (&w.stranger, private, None),
        (&w.stranger, public, Some((None, w.group))),
    ] {
        let mut read = w.scoped.read_as(viewer).await.expect("read");
        assert_eq!(
            epigraph_db::ExperimentRepository::hypothesis_target_of(&mut *read, viewer, id, None)
                .await
                .expect("target"),
            want
        );
        read.commit().await.expect("close");
    }
}

/// A run's tenancy is its hypothesis's whatever its writer states, and a
/// revision recorded while the hypothesis was private stays with its group
/// when the hypothesis is published. Narrowing hides every record.
///
/// Mutation: 472's oracle left without the `experiment` arm refuses the record
/// to the member that writes it; the follow trigger dropped fails the
/// narrowing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_records_of_a_run_follow_it_and_private_ones_stay_private(pool: PgPool) {
    let w = world(&pool).await;
    let run = NewRun {
        tenancy: Some((w.stranger_group, "public")),
        ..on(w.private_hypothesis)
    };
    let id = created(&w, &run, &conditions(json!({"secret": 1}))).await;
    let row = reads(&w, &w.member, id).await.expect("readable");
    assert_eq!(
        (row.owner_group_id, row.visibility.as_str()),
        (w.group, "group")
    );
    assert_eq!(revisions(&w, &w.member, id).await.len(), 1);

    set_claim_visibility(&pool, w.private_hypothesis, "public").await;
    assert_eq!(
        revise(&w, &w.member, id, 1, RunFields::default())
            .await
            .unwrap(),
        Some(RevisedRun::Revised(2))
    );
    assert!(reads(&w, &w.stranger, id).await.is_some(), "published");
    let seen = |v: &[RunRevision]| v.iter().map(|r| r.revision).collect::<Vec<_>>();
    assert_eq!(seen(&revisions(&w, &w.stranger, id).await), vec![2]);
    assert_eq!(seen(&revisions(&w, &w.member, id).await), vec![1, 2]);
    let chain = page(&w, &w.stranger, id, 0, 100).await.1.expect("chain");
    assert_eq!(
        (chain.status(), chain.unseen),
        ("incomplete", vec![(1, 1)]),
        "a withheld record is not a broken chain"
    );
    let chain = page(&w, &w.member, id, 0, 100).await.1.expect("chain");
    assert_eq!(chain.status(), "unbroken");

    set_claim_visibility(&pool, w.private_hypothesis, "group").await;
    assert_eq!(seen(&revisions(&w, &w.stranger, id).await), vec![0_i32; 0]);
    let public_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM provenance_log WHERE record_id = $1 AND visibility = 'public'",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(public_rows, 0, "every record follows a narrowing");
}

/// A parent must be readable and its group writable. A missing one and an
/// unreadable one get the same answer, and a reader of the child who does not
/// read the parent learns only that there is one.
///
/// Mutation: the guard reading the parent as its owner (SECURITY DEFINER)
/// tells the two apart; RUN03 dropped admits the readable parent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_parent_is_a_run_its_child_s_writer_may_write_beside(pool: PgPool) {
    let w = world(&pool).await;
    let hidden = created(&w, &alone(w.group, "group"), &RunFields::default()).await;
    let shown = created(&w, &alone(w.group, "public"), &RunFields::default()).await;
    let missing = Uuid::new_v4();
    let under = |parent| NewRun {
        parent_run_id: Some(parent),
        ..alone(w.stranger_group, "group")
    };
    let mut answers = Vec::new();
    for parent in [hidden, missing] {
        let e = create(&w, &w.stranger, &under(parent), &RunFields::default())
            .await
            .expect_err("no such parent for this session");
        assert_eq!(code(&e), "23503");
        answers.push(e.to_string().replace(&parent.to_string(), "PARENT"));
    }
    assert_eq!(answers[0], answers[1]);
    let e = create(&w, &w.stranger, &under(shown), &RunFields::default())
        .await
        .expect_err("a parent it reads but may not write");
    assert_eq!(code(&e), "42501");

    let child = NewRun {
        parent_run_id: Some(hidden),
        ..alone(w.group, "public")
    };
    let child = created(&w, &child, &RunFields::default()).await;
    let of = |r: epigraph_db::RunRow| (r.parent_run_id, r.parent_withheld);
    assert_eq!(
        of(reads(&w, &w.member, child).await.expect("member")),
        (Some(hidden), false)
    );
    assert_eq!(
        of(reads(&w, &w.stranger, child).await.expect("stranger")),
        (None, true)
    );
}

/// One run per owner group and key. The same request again is answered with the
/// first run; another request with that key is not; another group may use it.
///
/// Mutation: the replay comparison without `fields` answers `Replayed` for a
/// different request.
#[sqlx::test(migrations = "../../migrations")]
async fn an_idempotency_key_names_one_run_of_its_owner_group(pool: PgPool) {
    let w = world(&pool).await;
    let run = NewRun {
        idempotency_key: Some("bench-7"),
        ..on(w.private_hypothesis)
    };
    let fields = conditions(json!({"t": 1.50}));
    let id = created(&w, &run, &fields).await;
    revise(&w, &w.member, id, 1, conditions(json!({"t": 2})))
        .await
        .expect("revise");
    assert_eq!(
        create(&w, &w.member, &run, &fields).await.unwrap(),
        CreatedRun::Replayed(id),
        "a replay is compared with the first revision, not the current one"
    );
    for (run, fields) in [
        (run, conditions(json!({"t": 2}))),
        (
            NewRun {
                kind: "analysis",
                ..run
            },
            fields.clone(),
        ),
        (
            NewRun {
                idempotency_key: Some("bench-7"),
                ..alone(w.group, "group")
            },
            fields.clone(),
        ),
    ] {
        assert_eq!(
            create(&w, &w.member, &run, &fields).await.unwrap(),
            CreatedRun::KeyTaken(id)
        );
    }
    let elsewhere = NewRun {
        idempotency_key: Some("bench-7"),
        ..alone(w.stranger_group, "group")
    };
    assert!(matches!(
        create(&w, &w.stranger, &elsewhere, &fields).await.unwrap(),
        CreatedRun::Created(_)
    ));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM experiments")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 2);
}

async fn wait_for_a_lock(pool: &PgPool) {
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the second writer never waited for the first");
}

/// Two concurrent writers of one key make one run, and two concurrent
/// revisions of one revision make one.
///
/// Mutation: `FOR UPDATE` dropped from `revise_conn` makes the second reviser
/// fail (23505 on its record) instead of answering `Stale`.
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_writers_make_one_run_and_one_revision(pool: PgPool) {
    let w = world(&pool).await;
    let run = NewRun {
        idempotency_key: Some("k"),
        ..on(w.private_hypothesis)
    };
    let fields = conditions(json!({"t": 1}));
    let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
    let first = RunRepository::create_conn(&mut tx, &run, &fields, &w.by(w.author))
        .await
        .expect("first");
    let CreatedRun::Created(id) = first else {
        panic!("{first:?}")
    };
    let (second, ()) = tokio::join!(create(&w, &w.member, &run, &fields), async {
        wait_for_a_lock(&pool).await;
        tx.commit().await.expect("commit");
    });
    assert_eq!(second.unwrap(), CreatedRun::Replayed(id));

    let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
    let first = RunRepository::revise_conn(&mut tx, id, 1, |f| f, &w.by(w.author))
        .await
        .expect("first");
    assert_eq!(first, Some(RevisedRun::Revised(2)));
    let (second, ()) = tokio::join!(revise(&w, &w.member, id, 1, fields), async {
        wait_for_a_lock(&pool).await;
        tx.commit().await.expect("commit");
    });
    assert_eq!(second.unwrap(), Some(RevisedRun::Stale(2)));
    assert_eq!(revisions(&w, &w.member, id).await.len(), 2);
}

/// Moving a hypothesis to another group moves its runs and their records, also
/// when the group already uses a run's key: that run gives the key up.
///
/// Mutation: the guard's key arm dropped fails the claim's UPDATE on the unique
/// index.
#[sqlx::test(migrations = "../../migrations")]
async fn a_moved_run_gives_up_a_key_its_new_group_uses(pool: PgPool) {
    let w = world(&pool).await;
    let keyed = |key| NewRun {
        idempotency_key: Some(key),
        ..on(w.private_hypothesis)
    };
    let taken = created(&w, &keyed("taken"), &RunFields::default()).await;
    let free = created(&w, &keyed("free"), &RunFields::default()).await;
    let theirs = NewRun {
        idempotency_key: Some("taken"),
        ..alone(w.stranger_group, "group")
    };
    create(&w, &w.stranger, &theirs, &RunFields::default())
        .await
        .expect("their run");
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(w.private_hypothesis)
        .bind(w.stranger_group)
        .execute(&pool)
        .await
        .expect("move the hypothesis");
    let mut keys = Vec::new();
    for id in [taken, free] {
        let row = reads(&w, &w.stranger, id).await.expect("moved");
        assert_eq!(row.owner_group_id, w.stranger_group);
        assert_eq!(revisions(&w, &w.stranger, id).await.len(), 1);
        assert!(reads(&w, &w.member, id).await.is_none());
        keys.push(row.idempotency_key);
    }
    assert_eq!(keys, vec![None, Some("free".to_string())]);
}

/// 475's rule counts the people of a run.
///
/// Mutation: any of 494's three arms dropped answers NULL for its agent.
#[sqlx::test(migrations = "../../migrations")]
async fn the_people_of_a_run_are_principals(pool: PgPool) {
    let w = world(&pool).await;
    let mut agents = Vec::new();
    for _ in 0..3 {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agents (id, public_key, agent_type, key_kind) \
             VALUES ($1, $2, 'system', 'seed-derived')",
        )
        .bind(id)
        .bind([id.as_bytes().as_slice(), id.as_bytes().as_slice()].concat())
        .execute(&pool)
        .await
        .expect("an agent with no group and no key of its own");
        agents.push(id);
    }
    let reason = |a: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT public.epigraph_agent_principal_reason($1)",
            )
            .bind(a)
            .fetch_one(&pool)
            .await
            .expect("reason")
        }
    };
    for a in &agents {
        assert_eq!(reason(*a).await, None, "calibration");
    }
    let fields = RunFields {
        operator_agent_ids: Some(vec![w.author, agents[0]]),
        controller_agent_id: Some(agents[1]),
        ..RunFields::default()
    };
    let by = RunRecording {
        key: Some(EdgeSigningKey {
            signer: &w.signer,
            signer_id: agents[2],
        }),
        ..w.by(w.author)
    };
    let mut tx = w.scoped.begin_as(&w.member).await.expect("stamped tx");
    RunRepository::create_conn(&mut tx, &on(w.private_hypothesis), &fields, &by)
        .await
        .expect("create");
    tx.commit().await.expect("commit");
    let mut found = Vec::new();
    for a in agents {
        found.push(reason(a).await.unwrap_or_default());
    }
    assert_eq!(
        found,
        [
            "an operator or the controller of a run",
            "an operator or the controller of a run",
            "the signer of a run"
        ]
    );
}

fn migrator_through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// The `public` catalog by name: relations with their row-security flags,
/// functions (definition md5, owner, ACL), policies, triggers, constraints,
/// the table's columns, the entity-type tiers and the exemption registry.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || c.relrowsecurity::text || ' ' || c.relforcerowsecurity::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || a.attrelid::regclass::text || '.' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull::text \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.experiments'::regclass \
            AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname || ' ' || pol.polcmd::text || ' ' \
                || COALESCE(pg_get_expr(pol.polqual, pol.polrelid), '-') || ' ' \
                || COALESCE(pg_get_expr(pol.polwithcheck, pol.polrelid), '-') \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname || ' ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'tier ' || type_name || ' ' || tenancy_tier FROM entity_types \
         UNION ALL \
         SELECT 'exempt ' || table_name || ' ' || md5(reason || residual || reviewed_by) \
           FROM tenancy_exempt",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

async fn undo(pool: &PgPool) -> Result<(), sqlx::Error> {
    let sql = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/494-undo.sql"),
    )
    .expect("494-undo.sql");
    let mut conn = pool.acquire().await?;
    let done = sqlx::raw_sql(&sql).execute(&mut *conn).await.map(|_| ());
    if done.is_err() {
        // The file's own transaction is still open on this connection.
        sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await?;
    }
    done
}

/// `docs/runbooks/494-undo.sql` returns the catalog exactly to the one below
/// 494 and keeps the ledger's rows, a second run changes nothing, and it
/// refuses (55000) while a run has no hypothesis and over a function a later
/// migration re-stated.
///
/// Mutation: the undo without its count of runs that have no hypothesis fails
/// the first refusal; without the DROP of `epigraph_run_guard` the catalogs
/// differ.
#[sqlx::test(migrations = false)]
async fn the_494_undo_returns_the_catalog_below_494(pool: PgPool) {
    migrate(&pool, &migrator_through(493)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &migrator_through(494)).await;
    assert!(
        catalog(&pool)
            .await
            .difference(&before)
            .any(|e| e.starts_with("trg experiments.experiments_run_guard ")),
        "CALIBRATION: 494 adds the run guard"
    );
    let w = world(&pool).await;
    created(&w, &on(w.private_hypothesis), &RunFields::default()).await;
    let loner = created(&w, &alone(w.group, "group"), &RunFields::default()).await;
    let err = undo(&pool).await.expect_err("a run without a hypothesis");
    assert_eq!(sql_code(&err), "55000");
    assert!(err.to_string().contains("1 run(s)"), "{err}");
    sqlx::query("DELETE FROM experiments WHERE id = $1")
        .bind(loner)
        .execute(&pool)
        .await
        .expect("the operator decides");
    for run in ["first", "second"] {
        undo(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            catalog(&pool)
                .await
                .symmetric_difference(&before)
                .collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run"
        );
    }
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provenance_log WHERE record_type = 'experiment'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(kept, 2, "the ledger keeps its rows");

    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_experiment_inherit_tenancy()'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("definition");
    sqlx::raw_sql(&def.replacen("BEGIN", "BEGIN\n    -- a later migration's arm", 1))
        .execute(&pool)
        .await
        .expect("re-state the stamp");
    let err = undo(&pool).await.expect_err("a re-stated stamp is kept");
    assert_eq!(sql_code(&err), "55000");
}
