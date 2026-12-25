//! Migration 375's embedding outbox, on the APPLICATION ROLE: a claim committed
//! with no vector, inside the embedded population, leaves exactly one pending
//! `embedding_generation` job behind it, written in its own transaction
//! (backlog ccb47d69). Migration 480 does the same for a claim an UPDATE makes
//! embeddable again; its tests are the second half of this file.
//!
//! Every write here runs on `epigraph_app` (NOSUPERUSER, NOBYPASSRLS) through
//! `ScopedPool::connect_downgraded_for_tests` and `begin_as`, the stamped
//! transaction the request path writes claims on. The harness pool
//! (`#[sqlx::test]`'s superuser) only seeds the author and reads state back.
//!
//! What is pinned:
//! * a committed app-role insert enqueues ONE job, pending, retry 0 of 3,
//!   whose payload is the serde shape of `EpiGraphJob::EmbeddingGeneration`
//!   (`epigraph-jobs`'s `embedding_generation_payload_shape_is_pinned` holds
//!   the Rust side of the same literal);
//! * a claim inserted with a vector, a rolled-back insert, a telemetry-labelled
//!   claim and a `properties.event` claim enqueue none;
//! * the decision is made at COMMIT on the row as the transaction left it: a
//!   label, a `properties.event`, `is_current = false` or a vector written by
//!   UPDATE after the INSERT (what `POST /api/v1/claims` and `/submit/packet`
//!   do) enqueues nothing;
//! * the application role's own `INSERT INTO jobs` is still refused 42501 by
//!   119's `jobs_app` (the admission is the definer's, not a wider policy);
//! * the catalog shape (definer, owner, path, ACL, deferred constraint trigger);
//! * KEEP IN STEP (2b3db4d1's skip rule): the trigger's WHEN is
//!   `ClaimRepository`'s private `EMBEDDABLE_POPULATION` behind
//!   `embedding IS NULL`, less its `claim_encryption` clause (a WHEN cannot
//!   hold a subquery), and its body's predicate is the whole const, the seal
//!   clause included (a `fully_private` create seals its claim inside the
//!   insert transaction; `epigraph-api`'s `claims_embedding_outbox_http.rs`
//!   holds that path).
//!   [`the_trigger_when_is_the_embeddable_population_less_the_seal`] reads the
//!   const from `src/repos/claim/mod.rs` and fails when they diverge; change the
//!   const and the trigger (a new migration) together.
//!
//! Every arm that asserts "no job" sits beside a calibration arm of the same
//! shape that asserts one, so none of them passes on a database without 375.
//!
//! Uses the non-macro `sqlx::query` forms so the offline `.sqlx/` cache is not
//! extended for one test.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// The claim source this file holds the trigger against.
const CLAIM_RS: &str = include_str!("../src/repos/claim/mod.rs");

const MIGRATION_480: &str = include_str!("../../../migrations/480_embedding_outbox_on_return.sql");
const UNDO_480: &str = include_str!("../../../docs/runbooks/480-undo.sql");

/// A well-formed 1536-d pgvector literal, the dimension of `claims.embedding`.
fn pgvec() -> String {
    let parts: Vec<&str> = std::iter::repeat_n("0.001", 1536).collect();
    format!("[{}]", parts.join(","))
}

async fn app_role_scoped(pool: &PgPool) -> ScopedPool {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm in this file would be vacuous"
    );
    // The table grants, so a refusal below is row security and never a
    // missing GRANT.
    fixture::grant_app_privileges(pool, "epigraph_app").await;
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

/// An author with a personal group, and a viewer resolved for it.
async fn author(pool: &PgPool, label: &str) -> (Uuid, Uuid, Viewer) {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve author");
    (agent, group, viewer)
}

/// The shape of one claim insert.
struct Row<'a> {
    labels: &'a [&'a str],
    properties: Value,
    is_current: bool,
    vector: bool,
}

impl Row<'_> {
    const PLAIN: Row<'static> = Row {
        labels: &[],
        properties: Value::Null,
        is_current: true,
        vector: false,
    };
}

/// INSERT one public claim owned by the author's group, on `conn` (an
/// app-role stamped transaction).
async fn insert_claim(
    conn: &mut PgConnection,
    agent: Uuid,
    group: Uuid,
    content: &str,
    row: &Row<'_>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    let labels: Vec<String> = row.labels.iter().map(|s| (*s).to_string()).collect();
    let properties = if row.properties.is_null() {
        json!({})
    } else {
        row.properties.clone()
    };
    let vector = row.vector.then(pgvec);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels, properties, embedding) \
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, $4, 'public', $5, $6, $7, $8::vector)",
    )
    .bind(id)
    .bind(content)
    .bind(agent)
    .bind(row.is_current)
    .bind(group)
    .bind(&labels)
    .bind(&properties)
    .bind(vector)
    .execute(&mut *conn)
    .await?;
    Ok(id)
}

/// Insert and commit one claim on a fresh app-role stamped transaction.
async fn commit_claim(
    scoped: &ScopedPool,
    viewer: &Viewer,
    agent: Uuid,
    group: Uuid,
    content: &str,
    row: &Row<'_>,
) -> Uuid {
    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    let id = insert_claim(&mut tx, agent, group, content, row)
        .await
        .unwrap_or_else(|e| panic!("app-role insert of {content:?}: {e}"));
    tx.commit()
        .await
        .unwrap_or_else(|e| panic!("commit of {content:?}: {e}"));
    id
}

/// `(state, retry_count, max_retries, payload)` of every `embedding_generation`
/// job naming `claim`, read on the harness pool.
async fn jobs_for(pool: &PgPool, claim: Uuid) -> Vec<(String, i32, i32, Value)> {
    sqlx::query_as(
        "SELECT state::text, retry_count, max_retries, payload FROM jobs \
          WHERE job_type = 'embedding_generation' \
            AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read embedding jobs")
}

async fn job_count(pool: &PgPool, claim: Uuid) -> usize {
    jobs_for(pool, claim).await.len()
}

/// The one shape the trigger writes, the literal `epigraph-jobs` pins as the
/// serde form of `EpiGraphJob::EmbeddingGeneration { claim_id }`.
fn expected_payload(claim: Uuid) -> Value {
    json!({"EmbeddingGeneration": {"claim_id": claim.to_string()}})
}

/// (1) A committed app-role insert of a current claim with no vector leaves
/// exactly one pending job, retry 0 of 3, with the serde payload.
#[sqlx::test(migrations = "../../migrations")]
async fn a_committed_app_role_claim_enqueues_exactly_one_pending_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "outbox-one").await;
    let claim = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: one job",
        &Row::PLAIN,
    )
    .await;

    let jobs = jobs_for(&pool, claim).await;
    assert_eq!(
        jobs.len(),
        1,
        "a committed claim with no vector must leave exactly one embedding job: {jobs:?}"
    );
    let (state, retry, max, payload) = &jobs[0];
    assert_eq!(state, "pending");
    assert_eq!(*retry, 0);
    assert_eq!(
        *max, 3,
        "ConfigurableEmbeddingHandler::max_retries is 3; the row's budget must match it"
    );
    assert_eq!(payload, &expected_payload(claim));
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&pool)
        .await
        .expect("count jobs");
    assert_eq!(all, 1, "one claim, one job of any type");
}

/// (2) A claim inserted WITH a vector is owed nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_inserted_with_a_vector_enqueues_no_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "outbox-vector").await;
    let embedded = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: already embedded",
        &Row {
            vector: true,
            ..Row::PLAIN
        },
    )
    .await;
    let bare = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: bare sibling",
        &Row::PLAIN,
    )
    .await;
    assert_eq!(
        job_count(&pool, bare).await,
        1,
        "CALIBRATION: the same insert without a vector enqueues one"
    );
    assert_eq!(job_count(&pool, embedded).await, 0);
}

/// (3) A rolled-back insert leaves no job; the same insert committed does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rolled_back_claim_insert_leaves_no_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "outbox-rollback").await;

    let mut tx = scoped.begin_as(&viewer).await.expect("stamped transaction");
    let rolled = insert_claim(&mut tx, agent, group, "outbox: rolled back", &Row::PLAIN)
        .await
        .expect("app-role insert");
    tx.rollback().await.expect("rollback");

    let committed = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: committed sibling",
        &Row::PLAIN,
    )
    .await;
    assert_eq!(
        job_count(&pool, committed).await,
        1,
        "CALIBRATION: the same insert committed enqueues one"
    );
    assert_eq!(job_count(&pool, rolled).await, 0);
    let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
        .bind(rolled)
        .fetch_one(&pool)
        .await
        .expect("count claims");
    assert_eq!(claims, 0, "the rolled-back claim is gone too");
}

/// (4) The application role's own `INSERT INTO jobs` is still refused by
/// 119's `jobs_app` (42501), in the same stamped transaction shape whose claim
/// insert the trigger enqueues for.
#[sqlx::test(migrations = "../../migrations")]
async fn an_app_role_insert_into_jobs_is_still_refused(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "outbox-direct").await;
    let calibration = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: definer admits",
        &Row::PLAIN,
    )
    .await;
    assert_eq!(
        job_count(&pool, calibration).await,
        1,
        "CALIBRATION: the trigger's insert is admitted on this role"
    );

    let mut tx = scoped.begin_as(&viewer).await.expect("stamped transaction");
    let forged = Uuid::new_v4();
    let err = sqlx::query(
        "INSERT INTO jobs (id, job_type, payload, state, retry_count, max_retries, \
                           created_at, updated_at) \
         VALUES (gen_random_uuid(), 'embedding_generation', $1, 'pending', 0, 3, now(), now())",
    )
    .bind(expected_payload(forged))
    .execute(&mut *tx)
    .await
    .expect_err("an application session must not enqueue a job itself");
    let code = err
        .as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()));
    assert_eq!(
        code.as_deref(),
        Some("42501"),
        "the refusal must be jobs_app's row security, not another error: {err}"
    );
    drop(tx);
    assert_eq!(job_count(&pool, forged).await, 0);
}

/// (5) A telemetry-labelled claim and a `properties.event` claim enqueue
/// nothing, inserted that way.
#[sqlx::test(migrations = "../../migrations")]
async fn telemetry_and_event_claims_enqueue_no_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "outbox-telemetry").await;
    let telemetry = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: telemetry",
        &Row {
            labels: &["src:host", "telemetry"],
            ..Row::PLAIN
        },
    )
    .await;
    let event = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: event",
        &Row {
            properties: json!({"event": "session.start"}),
            ..Row::PLAIN
        },
    )
    .await;
    let not_current = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: not current",
        &Row {
            is_current: false,
            ..Row::PLAIN
        },
    )
    .await;
    // Same labels minus `telemetry`, and a `properties` whose `event` is JSON
    // null (`->>` reads NULL, so it is in the population, as for the const).
    let labelled = commit_claim(
        &scoped,
        &viewer,
        agent,
        group,
        "outbox: labelled sibling",
        &Row {
            labels: &["src:host"],
            properties: json!({"event": null, "kind": "note"}),
            ..Row::PLAIN
        },
    )
    .await;
    assert_eq!(
        job_count(&pool, labelled).await,
        1,
        "CALIBRATION: a labelled claim with a null event is in the population"
    );
    assert_eq!(job_count(&pool, telemetry).await, 0, "telemetry label");
    assert_eq!(job_count(&pool, event).await, 0, "properties.event");
    assert_eq!(job_count(&pool, not_current).await, 0, "is_current = false");
}

/// The decision is made at COMMIT, on the row as the transaction left it: the
/// HTTP routes write `labels` and `properties` by UPDATE after the INSERT, and
/// a batch path may write the vector in the same transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_in_the_insert_transaction_decides_at_commit(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "outbox-deferred").await;
    let updates: [(&str, String); 4] = [
        (
            "telemetry label",
            "UPDATE claims SET labels = ARRAY['telemetry'] WHERE id = $1".to_string(),
        ),
        (
            "properties.event",
            "UPDATE claims SET properties = '{\"event\": \"tick\"}'::jsonb WHERE id = $1"
                .to_string(),
        ),
        (
            "is_current = false",
            "UPDATE claims SET is_current = false WHERE id = $1".to_string(),
        ),
        (
            "a vector",
            format!(
                "UPDATE claims SET embedding = '{}'::vector WHERE id = $1",
                pgvec()
            ),
        ),
    ];
    for (what, update) in &updates {
        let mut tx = scoped.begin_as(&viewer).await.expect("stamped transaction");
        let id = insert_claim(
            &mut tx,
            agent,
            group,
            &format!("outbox: {what}"),
            &Row::PLAIN,
        )
        .await
        .expect("app-role insert");
        let n = sqlx::query(update)
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("app-role update ({what}): {e}"))
            .rows_affected();
        assert_eq!(n, 1, "the update ({what}) must reach the row");
        tx.commit().await.expect("commit");
        assert_eq!(
            job_count(&pool, id).await,
            0,
            "a claim given {what} before its insert commits is owed no job"
        );
    }

    // CALIBRATION: an UPDATE that leaves the row in the population (a label
    // that is not `telemetry`) still enqueues one, at commit.
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped transaction");
    let id = insert_claim(&mut tx, agent, group, "outbox: relabelled", &Row::PLAIN)
        .await
        .expect("app-role insert");
    sqlx::query("UPDATE claims SET labels = ARRAY['policy:active'] WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .expect("app-role relabel");
    let before_commit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("count before commit");
    assert_eq!(before_commit, 0, "nothing is visible before the commit");
    tx.commit().await.expect("commit");
    assert_eq!(job_count(&pool, id).await, 1);
}

/// The catalog shape: a maintenance-owned SECURITY DEFINER on 172's path that
/// no role but its owner may call, fired by an enabled, deferred constraint
/// trigger on `claims` after INSERT, for each row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_outbox_trigger_has_its_catalog_shape(pool: PgPool) {
    let (secdef, owner, config, public_exec, app_exec): (
        bool,
        String,
        Vec<String>,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, \
                coalesce(p.proconfig, '{}'::text[]), \
                EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a \
                         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'), \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE') \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_enqueue_claim_embedding()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the outbox function exists");
    assert!(secdef, "the function must be SECURITY DEFINER");
    assert_eq!(
        owner, "epigraph_maintenance",
        "jobs_app admits the insert through epigraph_definer_bypass(), i.e. the owner"
    );
    assert_eq!(config, vec!["search_path=pg_catalog, pg_temp".to_string()]);
    assert!(!public_exec, "EXECUTE must be revoked from PUBLIC");
    assert!(
        !app_exec,
        "the application role must not EXECUTE it directly"
    );

    let (tgtype, enabled, deferrable, deferred, is_constraint, func): (
        i16,
        String,
        bool,
        bool,
        bool,
        String,
    ) = sqlx::query_as(
        "SELECT t.tgtype, t.tgenabled::text, t.tgdeferrable, t.tginitdeferred, \
                t.tgconstraint <> 0, t.tgfoid::regprocedure::text \
           FROM pg_trigger t \
          WHERE t.tgrelid = 'public.claims'::regclass AND t.tgname = 'claims_enqueue_embedding'",
    )
    .fetch_one(&pool)
    .await
    .expect("the outbox trigger exists");
    // tgtype bits: 1 ROW, 2 BEFORE, 4 INSERT, 8 DELETE, 16 UPDATE, 64 INSTEAD.
    assert_eq!(tgtype, 1 | 4, "AFTER INSERT FOR EACH ROW, nothing else");
    assert_eq!(enabled, "O", "the trigger must be enabled");
    assert!(
        is_constraint && deferrable && deferred,
        "a DEFERRABLE INITIALLY DEFERRED constraint trigger: it must fire at COMMIT"
    );
    assert_eq!(func, "epigraph_enqueue_claim_embedding()");
}

// ===================================================================
// KEEP IN STEP: the trigger and `EMBEDDABLE_POPULATION`
// ===================================================================

/// `ClaimRepository`'s private `EMBEDDABLE_POPULATION`, read from
/// `src/repos/claim/mod.rs` and un-escaped as rustc reads the literal.
fn embeddable_population() -> String {
    const MARKER: &str = "const EMBEDDABLE_POPULATION: &str = \"";
    assert_eq!(
        CLAIM_RS.matches(MARKER).count(),
        1,
        "src/repos/claim/mod.rs must define EMBEDDABLE_POPULATION exactly once as a plain string \
         literal; if its form changed, update this reader (and keep migration 375's trigger in \
         step with it)"
    );
    let start = CLAIM_RS.find(MARKER).unwrap() + MARKER.len();
    let rest = &CLAIM_RS[start..];
    let end = rest
        .find("\";")
        .expect("the EMBEDDABLE_POPULATION literal is terminated");
    let raw = &rest[..end];
    // `\` + newline drops the newline and the next line's leading whitespace
    // (and keeps whatever precedes the `\`); `\"` and `\\` are themselves.
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\n') => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            Some(e @ ('"' | '\\')) => out.push(e),
            other => panic!(
                "EMBEDDABLE_POPULATION uses an escape this reader does not handle ({other:?}); \
                 extend the reader"
            ),
        }
    }
    out
}

/// Split a predicate on its top-level ` AND `s (outside parentheses and
/// string literals).
fn top_level_conjuncts(predicate: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut quoted, mut last) = (0i32, false, 0usize);
    let bytes = predicate.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth -= 1,
            b' ' if !quoted && depth == 0 && predicate[i..].starts_with(" AND ") => {
                out.push(predicate[last..i].trim().to_string());
                i += " AND ".len();
                last = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(predicate[last..].trim().to_string());
    out
}

/// Prefix every bare reference to a `claims` column in `clause` with
/// `qualifier` (`NEW.` for a WHEN, `c.` for the function body), leaving
/// string literals, qualified names and function calls alone.
fn qualify(clause: &str, columns: &BTreeSet<String>, qualifier: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = clause.chars().collect();
    let mut i = 0;
    let mut quoted = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            quoted = !quoted;
            out.push(c);
            i += 1;
            continue;
        }
        if quoted || !(c.is_ascii_alphabetic() || c == '_') {
            out.push(c);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
            i += 1;
        }
        let ident: String = chars[start..i].iter().collect();
        let after_dot = start > 0 && chars[start - 1] == '.';
        let is_call = chars.get(i) == Some(&'(');
        if !after_dot && !is_call && columns.contains(&ident) {
            out.push_str(qualifier);
        }
        out.push_str(&ident);
    }
    out
}

/// The `WHEN (...)` expression of a trigger, from `pg_get_triggerdef`.
fn when_of(triggerdef: &str) -> String {
    let start = triggerdef
        .find(" WHEN (")
        .unwrap_or_else(|| panic!("no WHEN clause in {triggerdef}"))
        + " WHEN ".len();
    let end = triggerdef
        .rfind(" EXECUTE FUNCTION ")
        .unwrap_or_else(|| panic!("no EXECUTE FUNCTION in {triggerdef}"));
    triggerdef[start..end].to_string()
}

/// PostgreSQL's deparse of `when` as a row trigger's WHEN, on a scratch copy
/// of `claims` in a rolled-back transaction (the deparse of a WHEN does not
/// depend on the table it sits on, only on the column types).
async fn deparsed_when(pool: &PgPool, event: &str, when: &str) -> Result<String, sqlx::Error> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("CREATE TEMP TABLE embedding_pin_probe (LIKE public.claims) ON COMMIT DROP")
        .execute(&mut *tx)
        .await
        .expect("scratch copy of claims");
    sqlx::query(&format!(
        "CREATE TRIGGER embedding_pin_probe_t AFTER {event} ON embedding_pin_probe \
         FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION public.epigraph_enqueue_claim_embedding()"
    ))
    .execute(&mut *tx)
    .await?;
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t \
          WHERE t.tgname = 'embedding_pin_probe_t'",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("read the scratch trigger");
    tx.rollback().await.expect("rollback");
    Ok(when_of(&def))
}

/// `EMBEDDABLE_POPULATION`'s clauses: the ones a WHEN can hold, and the one
/// (the `claim_encryption` subquery) it cannot.
struct Population {
    columns: BTreeSet<String>,
    kept: Vec<String>,
    sealed: String,
}

async fn population(pool: &PgPool) -> Population {
    let columns: BTreeSet<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'claims'",
    )
    .fetch_all(pool)
    .await
    .expect("claims columns")
    .into_iter()
    .collect();

    let text = embeddable_population();
    let clauses = top_level_conjuncts(&text);
    let (mut sealed, kept): (Vec<String>, Vec<String>) = clauses
        .iter()
        .cloned()
        .partition(|c| c.contains("claim_encryption"));
    assert_eq!(
        sealed.len(),
        1,
        "exactly one EMBEDDABLE_POPULATION clause (the claim_encryption subquery) is left to the \
         handler; found {sealed:?} in {clauses:?}"
    );
    assert!(
        !kept.is_empty(),
        "EMBEDDABLE_POPULATION has no clause besides the seal: {text}"
    );
    Population {
        columns,
        kept,
        sealed: sealed.remove(0),
    }
}

/// `function`'s re-check at COMMIT carries every `EMBEDDABLE_POPULATION`
/// clause, the seal's included, on the re-read row `c`.
async fn assert_body_rechecks_the_population(pool: &PgPool, function: &str) {
    let Population {
        columns,
        kept,
        sealed,
    } = population(pool).await;
    // The body's re-check at COMMIT carries every kept clause on `c.`.
    let body: String =
        sqlx::query_scalar("SELECT prosrc FROM pg_proc WHERE oid = $1::regprocedure")
            .bind(format!("public.{function}()"))
            .fetch_one(pool)
            .await
            .expect("the outbox function exists");
    let squash = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace("( ", "(")
            .replace(" )", ")")
    };
    let body = squash(&body);
    for clause in &kept {
        let on_row = squash(&qualify(clause, &columns, "c."));
        assert!(
            body.contains(&on_row),
            "the outbox function's re-check does not carry EMBEDDABLE_POPULATION's clause \
             `{on_row}`; keep it in step (2b3db4d1)"
        );
    }
    // The seal clause, which the WHEN cannot hold, is the body's to check: a
    // `fully_private` create seals its claim before COMMIT. The const names
    // the outer row `claims` and the table unqualified; the body names the
    // re-read row `c` and qualifies the table (its path is `pg_catalog,
    // pg_temp`).
    let seal_on_row = squash(
        &qualify(&sealed, &columns, "c.")
            .replace("claims.id", "c.id")
            .replace("FROM claim_encryption", "FROM public.claim_encryption"),
    );
    assert!(
        seal_on_row.contains("public.claim_encryption") && seal_on_row.contains("= c.id"),
        "fixture: the seal clause maps onto the re-read row: {seal_on_row}"
    );
    assert!(
        body.contains(&seal_on_row),
        "the outbox function's re-check does not carry EMBEDDABLE_POPULATION's seal clause \
         `{seal_on_row}`: a claim sealed in its insert transaction would queue a job the \
         handler always refuses; keep it in step (2b3db4d1)"
    );
    assert!(
        body.contains("c.embedding IS NULL"),
        "the re-check must skip a row that gained a vector in its transaction"
    );
}

/// **The divergence pin** (2b3db4d1's skip rule). Migration 375's WHEN must be
/// `embedding IS NULL` followed by `EMBEDDABLE_POPULATION`'s clauses in the
/// const's order, less exactly one clause, the `claim_encryption` subquery (a
/// WHEN cannot hold a subquery). The comparison is PostgreSQL's own deparse
/// of both expressions, so whitespace, parentheses and casing do not matter and
/// any change of meaning does. The function body re-checks EVERY const clause
/// at COMMIT on the re-read row (`c.`), the seal clause included (on
/// `public.claim_encryption`, keyed on `c.id`), and must carry each of them
/// verbatim up to whitespace; the in-transaction UPDATE test and the API
/// crate's `fully_private` HTTP test are what hold the body's behaviour.
///
/// When this fails: the const and the trigger have drifted. Re-state the
/// trigger and its function in a NEW migration with the const's clauses
/// (never edit 375), in the same change as the const.
#[sqlx::test(migrations = "../../migrations")]
async fn the_trigger_when_is_the_embeddable_population_less_the_seal(pool: PgPool) {
    let Population { columns, kept, .. } = population(&pool).await;

    let mut when = vec!["NEW.embedding IS NULL".to_string()];
    when.extend(kept.iter().map(|c| qualify(c, &columns, "NEW.")));
    let built = when.join(" AND ");
    let expected = deparsed_when(&pool, "INSERT", &built)
        .await
        .unwrap_or_else(|e| {
            panic!(
            "a WHEN built from EMBEDDABLE_POPULATION does not compile ({e}): {built}. A clause \
             the trigger cannot express needs a decision, not a skip"
        )
        });

    let actual_def: String = sqlx::query_scalar(
        "SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t \
          WHERE t.tgrelid = 'public.claims'::regclass AND t.tgname = 'claims_enqueue_embedding'",
    )
    .fetch_one(&pool)
    .await
    .expect("the outbox trigger exists");
    let actual = when_of(&actual_def);
    assert_eq!(
        actual, expected,
        "migration 375's WHEN has drifted from EMBEDDABLE_POPULATION (less its seal clause). \
         Keep them in step (2b3db4d1): re-state the trigger in a new migration"
    );

    // CALIBRATION: the comparison sees a dropped clause.
    let mut short = vec!["NEW.embedding IS NULL".to_string()];
    short.extend(
        kept.iter()
            .take(kept.len() - 1)
            .map(|c| qualify(c, &columns, "NEW.")),
    );
    let short = deparsed_when(&pool, "INSERT", &short.join(" AND "))
        .await
        .expect("a shorter WHEN compiles");
    assert_ne!(
        actual, short,
        "CALIBRATION: a WHEN without the const's last kept clause must deparse differently"
    );

    assert_body_rechecks_the_population(&pool, "epigraph_enqueue_claim_embedding").await;
}

// ===================================================================
// Migration 480: a claim an UPDATE makes embeddable again
// ===================================================================

/// One UPDATE on a fresh app-role stamped transaction, committed.
async fn commit_update(scoped: &ScopedPool, viewer: &Viewer, claim: Uuid, set: &str) {
    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    update(&mut tx, claim, set).await;
    tx.commit()
        .await
        .unwrap_or_else(|e| panic!("commit of {set:?}: {e}"));
}

async fn update(conn: &mut PgConnection, claim: Uuid, set: &str) {
    let n = sqlx::query(&format!("UPDATE claims SET {set} WHERE id = $1"))
        .bind(claim)
        .execute(conn)
        .await
        .unwrap_or_else(|e| panic!("update {set:?}: {e}"))
        .rows_affected();
    assert_eq!(n, 1, "{set:?} must reach the row");
}

const CURRENT: &str = "is_current = true";
const NOT_CURRENT: &str = "is_current = false";

/// A claim the author committed non-current, which 375 enqueues nothing for:
/// any job it has later is 480's.
async fn retired_claim(
    pool: &PgPool,
    scoped: &ScopedPool,
    (agent, group, viewer): &(Uuid, Uuid, Viewer),
    content: &str,
) -> Uuid {
    let row = Row {
        is_current: false,
        ..Row::PLAIN
    };
    let claim = commit_claim(scoped, viewer, *agent, *group, content, &row).await;
    assert_eq!(job_count(pool, claim).await, 0, "PRECONDITION: no job yet");
    claim
}

/// Every way back into the population leaves exactly one job, 375's row
/// exactly: pending, 0 of 3, and a payload that is the claim's id.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_comes_back_enqueues_exactly_one_pending_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-one").await;
    let (agent, group, viewer) = &who;
    let event = json!({"event": "tick", "kind": "note"});
    let cases = [
        (
            Row {
                is_current: false,
                ..Row::PLAIN
            },
            CURRENT,
        ),
        (
            Row {
                labels: &["telemetry", "src:host"],
                ..Row::PLAIN
            },
            "labels = array_remove(labels, 'telemetry')",
        ),
        (
            Row {
                properties: event,
                ..Row::PLAIN
            },
            "properties = properties - 'event'",
        ),
    ];
    for (row, back) in &cases {
        let content = format!("return: {back}");
        let claim = commit_claim(&scoped, viewer, *agent, *group, &content, row).await;
        assert_eq!(job_count(&pool, claim).await, 0, "PRECONDITION: {back}");
        commit_update(&scoped, viewer, claim, back).await;
        assert_eq!(
            jobs_for(&pool, claim).await,
            [("pending".to_string(), 0, 3, expected_payload(claim))],
            "{back}"
        );
    }
}

/// The label writer every surface routes through does it too.
#[sqlx::test(migrations = "../../migrations")]
async fn removing_the_telemetry_label_through_the_repository_enqueues_a_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let (agent, group, viewer) = author(&pool, "return-label").await;
    let row = Row {
        labels: &["telemetry"],
        ..Row::PLAIN
    };
    let claim = commit_claim(&scoped, &viewer, agent, group, "return: label", &row).await;
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped transaction");
    let left = ClaimRepository::update_labels_conn(&mut tx, claim, &[], &["telemetry".to_string()])
        .await
        .expect("remove the label");
    assert!(left.is_empty(), "{left:?}");
    tx.commit().await.expect("commit");
    assert_eq!(job_count(&pool, claim).await, 1);
}

/// The decision is made at COMMIT: a rolled-back return, one that is undone or
/// gains a vector in its transaction, and a claim that kept its vector while
/// it was out, enqueue nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_return_that_does_not_commit_as_one_enqueues_no_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-none").await;
    let (agent, group, viewer) = &who;

    let rolled = retired_claim(&pool, &scoped, &who, "return: rolled back").await;
    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    update(&mut tx, rolled, CURRENT).await;
    tx.rollback().await.expect("rollback");
    assert_eq!(job_count(&pool, rolled).await, 0, "rolled back");

    let vector = format!("embedding = '{}'::vector", pgvec());
    for then in [NOT_CURRENT, "labels = ARRAY['telemetry']", vector.as_str()] {
        let claim = retired_claim(&pool, &scoped, &who, &format!("return: {:.20}", then)).await;
        let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
        update(&mut tx, claim, CURRENT).await;
        update(&mut tx, claim, then).await;
        tx.commit().await.expect("commit");
        assert_eq!(job_count(&pool, claim).await, 0, "{then:.40}");
    }

    let kept = Row {
        labels: &["telemetry"],
        vector: true,
        ..Row::PLAIN
    };
    let kept = commit_claim(&scoped, viewer, *agent, *group, "return: kept", &kept).await;
    commit_update(&scoped, viewer, kept, "labels = '{}'").await;
    assert_eq!(job_count(&pool, kept).await, 0, "it still has its vector");

    // CALIBRATION, and one job for two returns in one transaction.
    let claim = retired_claim(&pool, &scoped, &who, "return: twice").await;
    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    for set in [CURRENT, NOT_CURRENT, CURRENT] {
        update(&mut tx, claim, set).await;
    }
    tx.commit().await.expect("commit");
    assert_eq!(job_count(&pool, claim).await, 1);
}

/// A sealed claim gets no job, sealed before it comes back or in the same
/// transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_that_comes_back_enqueues_no_job(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-sealed").await;
    let group = who.1;
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')")
        .bind(group)
        .execute(&pool)
        .await
        .expect("seed key epoch");
    // On the harness pool: which role may seal is not what is asked here.
    for (seal, expected) in [("before", 0), ("within", 0), ("never", 1)] {
        let claim = retired_claim(&pool, &scoped, &who, &format!("return: sealed {seal}")).await;
        // Only a group-private claim may be sealed.
        update(
            &mut pool.acquire().await.expect("acquire"),
            claim,
            "visibility = 'group'",
        )
        .await;
        let mut tx = pool.begin().await.expect("begin");
        for step in ["before", "return", "within"] {
            if step == "return" {
                update(&mut tx, claim, CURRENT).await;
            } else if step == seal {
                sqlx::query(
                    "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                                   encrypted_content) \
                     VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
                )
                .bind(claim)
                .bind(group)
                .execute(&mut *tx)
                .await
                .expect("seal");
            }
        }
        tx.commit().await.expect("commit");
        assert_eq!(job_count(&pool, claim).await, expected, "sealed {seal}");
    }
}

async fn set_job_state(pool: &PgPool, claim: Uuid, state: &str) {
    let n = sqlx::query(
        "UPDATE jobs SET state = $2 \
          WHERE payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .bind(state)
    .execute(pool)
    .await
    .expect("set the job's state")
    .rows_affected();
    assert_eq!(n, 1);
}

/// A pending job is enough. One that already ran, or is running and may have
/// read the claim as it was, is not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_return_adds_a_job_only_when_none_is_pending(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-pending").await;
    let viewer = &who.2;
    for (state, expected) in [
        ("pending", 1),
        ("running", 2),
        ("completed", 2),
        ("failed", 2),
    ] {
        let claim = retired_claim(&pool, &scoped, &who, &format!("return: {state}")).await;
        commit_update(&scoped, viewer, claim, CURRENT).await;
        set_job_state(&pool, claim, state).await;
        commit_update(&scoped, viewer, claim, NOT_CURRENT).await;
        commit_update(&scoped, viewer, claim, CURRENT).await;
        let pending = jobs_for(&pool, claim).await;
        assert_eq!(pending.len(), expected, "{state}: {pending:?}");
        assert_eq!(
            pending.iter().filter(|j| j.0 == "pending").count(),
            1,
            "{state}: {pending:?}"
        );
    }
}

/// The pending job a return counts on is as good as the new one it stands in
/// for: its spent attempts are given back. Its id, its not-before time and its
/// last error stay.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reused_pending_job_gets_its_full_retries_back(pool: PgPool) {
    type Job = (Uuid, String, i32, i32, bool, Option<String>);
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-retries").await;
    let viewer = &who.2;
    let claim = retired_claim(&pool, &scoped, &who, "return: spent retries").await;
    commit_update(&scoped, viewer, claim, CURRENT).await;
    let id: Uuid = sqlx::query_scalar(
        "UPDATE jobs SET retry_count = 2, run_after = now() + interval '1 hour', \
                         error_message = 'provider said no' \
          WHERE payload #>> '{EmbeddingGeneration,claim_id}' = $1::text RETURNING id",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("spend two of the three attempts");
    commit_update(&scoped, viewer, claim, NOT_CURRENT).await;
    commit_update(&scoped, viewer, claim, CURRENT).await;
    let jobs: Vec<Job> = sqlx::query_as(
        "SELECT id, state::text, retry_count, max_retries, run_after > now(), error_message \
           FROM jobs WHERE payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("jobs");
    let error = Some("provider said no".to_string());
    assert_eq!(jobs, [(id, "pending".to_string(), 0, 3, true, error)]);
}

/// Giving the attempts back writes the job's row, so a drain statement that
/// began before the return committed can meet the row's older version. The
/// drain's own claim, raced against the return, still takes a job once: no job
/// is lost, and none is taken twice or taken with attempts another session has
/// since given back. Older jobs that are not due make the drain read for a while
/// before it reaches the row. A job held by an uncommitted return is rare here;
/// the next test pins it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_return_that_gives_attempts_back_races_the_drain_safely(pool: PgPool) {
    use epigraph_db::repos::job::{JobRepository, JobRow};
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-race").await;
    let viewer = &who.2;
    let types = ["embedding_generation".to_string()];
    sqlx::query(
        "INSERT INTO jobs (id, job_type, payload, state, retry_count, max_retries, created_at, \
                           updated_at, run_after) \
         SELECT gen_random_uuid(), 'embedding_generation', '{}', 'pending', 0, 3, \
                now() - interval '1 day', now(), now() + interval '1 day' \
           FROM generate_series(1, 20000)",
    )
    .execute(&pool)
    .await
    .expect("jobs that are not due");
    let claim = retired_claim(&pool, &scoped, &who, "return: raced").await;

    // Orders seen: the drain first; the return first; the return committed while
    // the drain's statement was running.
    let mut seen = [0_u32; 3];
    for round in 0..600_u64 {
        if round >= 60 && seen[0] > 0 && seen[2] > 0 {
            break;
        }
        sqlx::query("DELETE FROM jobs WHERE payload <> '{}'")
            .execute(&pool)
            .await
            .expect("clear");
        commit_update(&scoped, viewer, claim, NOT_CURRENT).await;
        sqlx::query(
            "INSERT INTO jobs (id, job_type, payload, state, retry_count, max_retries, \
                               created_at, updated_at) \
             VALUES (gen_random_uuid(), 'embedding_generation', \
                     jsonb_build_object('EmbeddingGeneration', \
                                        jsonb_build_object('claim_id', $1::uuid)), \
                     'pending', 2, 3, now(), now())",
        )
        .bind(claim)
        .execute(&pool)
        .await
        .expect("a job with one attempt left");

        // Every third round starts the return late, the others the drain.
        let late = std::time::Duration::from_micros(round / 3 % 12 * 700);
        let (drain_waits, return_waits) = match round % 3 {
            0 => (std::time::Duration::ZERO, late),
            _ => (late, std::time::Duration::ZERO),
        };
        let drain = async {
            tokio::time::sleep(drain_waits).await;
            JobRepository::claim_next_pending_of_types(&pool, &types, &[])
                .await
                .expect("the drain's claim")
        };
        let back = async {
            tokio::time::sleep(return_waits).await;
            let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
            update(&mut tx, claim, CURRENT).await;
            let at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .expect("clock");
            tx.commit().await.expect("the return commits");
            at
        };
        let (taken, before_commit): (Option<JobRow>, _) = tokio::join!(drain, back);

        let mut rows: Vec<(Uuid, String, i32)> = sqlx::query_as(
            "SELECT id, state::text, retry_count FROM jobs WHERE payload <> '{}' ORDER BY state",
        )
        .fetch_all(&pool)
        .await
        .expect("jobs");
        match taken {
            // The drain had it first: it runs with the attempts it had, and the
            // claim has a job of its own.
            Some(job) if job.retry_count == 2 => {
                seen[0] += 1;
                assert_eq!(rows.len(), 2, "{rows:?}");
                assert_eq!((rows[0].1.as_str(), rows[0].2), ("pending", 0), "{rows:?}");
                assert_eq!(rows[1], (job.id, "running".to_string(), 2));
            }
            // It took the job the return had renewed.
            Some(job) => {
                assert_eq!(rows, [(job.id, "running".to_string(), 0)]);
                if job.started_at.expect("started") < before_commit {
                    seen[2] += 1;
                }
            }
            // The return held it: it is there for the next pass.
            None => {
                seen[1] += 1;
                let (id, state, retries) = rows.remove(0);
                assert_eq!((state.as_str(), retries), ("pending", 0));
                assert!(rows.is_empty(), "{rows:?}");
                let next = JobRepository::claim_next_pending_of_types(&pool, &types, &[])
                    .await
                    .expect("the drain's next claim")
                    .expect("the job is still there");
                assert_eq!((next.id, next.retry_count), (id, 0));
            }
        }
    }
    println!("OUTCOME drain first, held, renewed under a running drain: {seen:?}");
    assert!(seen[0] > 0 && seen[2] > 0, "CALIBRATION: {seen:?}");
}

/// The two sides of the race with the drain, which takes a pending job
/// `FOR UPDATE SKIP LOCKED`: a job it is taking does not count, and one the
/// return counts on cannot be taken before the return commits.
#[sqlx::test(migrations = "../../migrations")]
async fn a_return_and_the_drain_cannot_both_count_on_one_job(pool: PgPool) {
    const TAKE: &str = "SELECT id FROM jobs WHERE state = 'pending' \
                          AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text \
                          FOR UPDATE SKIP LOCKED";
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-drain").await;
    let viewer = &who.2;

    let taken = retired_claim(&pool, &scoped, &who, "return: taken").await;
    commit_update(&scoped, viewer, taken, CURRENT).await;
    commit_update(&scoped, viewer, taken, NOT_CURRENT).await;
    let mut drain = pool.begin().await.expect("begin");
    let ids: Vec<Uuid> = sqlx::query_scalar(TAKE)
        .bind(taken)
        .fetch_all(&mut *drain)
        .await
        .expect("take the job");
    assert_eq!(ids.len(), 1, "CALIBRATION: the drain takes the job");
    commit_update(&scoped, viewer, taken, CURRENT).await;
    drain.rollback().await.expect("rollback");
    assert_eq!(job_count(&pool, taken).await, 2, "a job being taken");

    let counted = retired_claim(&pool, &scoped, &who, "return: counted").await;
    commit_update(&scoped, viewer, counted, CURRENT).await;
    commit_update(&scoped, viewer, counted, NOT_CURRENT).await;
    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    update(&mut tx, counted, CURRENT).await;
    sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
        .execute(&mut *tx)
        .await
        .expect("run the deferred triggers");
    let ids: Vec<Uuid> = sqlx::query_scalar(TAKE)
        .bind(counted)
        .fetch_all(&pool)
        .await
        .expect("look for the job");
    assert!(ids.is_empty(), "held until the return commits: {ids:?}");
    tx.commit().await.expect("commit");
    let ids: Vec<Uuid> = sqlx::query_scalar(TAKE)
        .bind(counted)
        .fetch_all(&pool)
        .await
        .expect("look for the job");
    assert_eq!(ids.len(), 1);
    assert_eq!(job_count(&pool, counted).await, 1, "no second job");
}

/// An UPDATE that changes no membership never reaches the function, a bulk
/// one included. The function is replaced by one that raises, so a trigger
/// event would fail the statement's transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ordinary_update_never_calls_the_function(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-ordinary").await;
    let (agent, group, viewer) = &who;
    commit_claim(&scoped, viewer, *agent, *group, "plain", &Row::PLAIN).await;
    let vector = Row {
        vector: true,
        ..Row::PLAIN
    };
    commit_claim(&scoped, viewer, *agent, *group, "embedded", &vector).await;
    let telemetry = Row {
        labels: &["telemetry"],
        properties: json!({"event": "tick"}),
        ..Row::PLAIN
    };
    commit_claim(&scoped, viewer, *agent, *group, "telemetry", &telemetry).await;
    let retired = retired_claim(&pool, &scoped, &who, "retired").await;
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_enqueue_claim_embedding_on_return() \
         RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'called'; END $$",
    )
    .execute(&pool)
    .await
    .expect("replace the function");

    for set in [
        "truth_value = 0.6",
        "labels = labels",
        "labels = array_append(labels, 'note')",
        "properties = properties || '{\"kind\": \"note\"}'",
        "is_current = is_current",
        "is_current = is_current, labels = labels, properties = properties, updated_at = now()",
        // Out of the population one way, still out the other.
        "properties = properties - 'event'",
        "embedding = NULL",
        "labels = array_append(labels, 'telemetry')",
        NOT_CURRENT,
    ] {
        let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
        let n = sqlx::query(&format!("UPDATE claims SET {set}"))
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{set}: {e}"))
            .rows_affected();
        assert_eq!(n, 4, "{set}");
        tx.commit().await.unwrap_or_else(|e| panic!("{set}: {e}"));
    }

    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    update(&mut tx, retired, "labels = '{}', is_current = true").await;
    let err = tx
        .commit()
        .await
        .expect_err("CALIBRATION: a return calls it");
    assert!(err.to_string().contains("called"), "{err}");
}

/// The catalog shape of 480's function, trigger and index; the predicates are
/// the next test's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_return_trigger_has_its_catalog_shape(pool: PgPool) {
    let function: (bool, String, Vec<String>, bool, bool) = sqlx::query_as(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.proconfig, \
                EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a \
                         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'), \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE') \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_enqueue_claim_embedding_on_return()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the function exists");
    assert_eq!(
        function,
        (
            true,
            "epigraph_maintenance".to_string(),
            vec![
                "search_path=pg_catalog, pg_temp".to_string(),
                "enable_seqscan=off".to_string()
            ],
            false,
            false
        ),
        "definer, owner, path, EXECUTE of PUBLIC and of the application role"
    );

    let trigger: (i16, String, bool, bool, bool, Vec<String>) = sqlx::query_as(
        "SELECT t.tgtype, t.tgenabled::text, t.tgdeferrable, t.tginitdeferred, \
                t.tgconstraint <> 0, \
                ARRAY(SELECT a.attname::text FROM pg_attribute a \
                       WHERE a.attrelid = t.tgrelid AND a.attnum = ANY(t.tgattr::int2[]) \
                       ORDER BY 1) \
           FROM pg_trigger t \
          WHERE t.tgrelid = 'public.claims'::regclass \
            AND t.tgname = 'claims_enqueue_embedding_on_return'",
    )
    .fetch_one(&pool)
    .await
    .expect("the trigger exists");
    let columns = ["is_current", "labels", "properties"].map(String::from);
    // tgtype bits: 1 ROW, 16 UPDATE.
    assert_eq!(
        trigger,
        (1 | 16, "O".to_string(), true, true, true, columns.to_vec()),
        "AFTER UPDATE OF its columns FOR EACH ROW, enabled, deferred to COMMIT"
    );

    let index: String = sqlx::query_scalar(
        "SELECT pg_get_indexdef('public.jobs_pending_claim_embedding_idx'::regclass)",
    )
    .fetch_one(&pool)
    .await
    .expect("the index exists");
    for part in [
        "epigraph_embedding_job_claim_id(payload)",
        "embedding_generation",
        "pending",
    ] {
        assert!(index.contains(part), "{part}: {index}");
    }

    let accessor: (bool, String, Vec<String>) = sqlx::query_as(
        "SELECT proleakproof, provolatile::text, proconfig FROM pg_proc \
          WHERE oid = 'public.epigraph_embedding_job_claim_id(jsonb)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the accessor exists");
    assert_eq!(
        accessor,
        (
            true,
            "i".to_string(),
            vec!["search_path=pg_catalog, pg_temp".to_string()]
        ),
        "leakproof, immutable, and not inlined back to the bare operator"
    );
}

/// The function's own look-up of a pending job is an index probe on the claim's
/// id in the frame it runs in: `jobs`' policies bind the maintenance role, so
/// only a LEAKPROOF expression can be an index condition there. The bare
/// operator is the calibration: with an index of its own it still is not one.
/// `jobs` is empty and vacuumed, when a scan looks cheapest and the function's
/// own settings must still choose the probe: its plan is cached.
#[sqlx::test(migrations = "../../migrations")]
async fn the_pending_job_look_up_is_an_index_probe_under_row_security(pool: PgPool) {
    let body: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc \
          WHERE oid = 'public.epigraph_enqueue_claim_embedding_on_return()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the function exists");
    let (_, from) = body
        .split_once("SELECT j.id INTO v_job\n       FROM public.jobs")
        .expect("the body looks a pending job up");
    let (rest, _) = from.split_once(';').expect("a statement");
    let look_up = format!("SELECT 1 FROM public.jobs{rest}")
        .replace("NEW.id::text", &format!("'{}'", Uuid::new_v4()));
    let accessor = "public.epigraph_embedding_job_claim_id(j.payload)";
    assert!(look_up.contains(accessor), "{look_up}");
    let bare = look_up.replace(accessor, "j.payload #>> '{EmbeddingGeneration,claim_id}'");

    sqlx::query("VACUUM ANALYZE public.jobs")
        .execute(&pool)
        .await
        .expect("vacuum");
    let mut tx = pool.begin().await.expect("begin");
    for stmt in [
        "CREATE INDEX jobs_bare_calibration ON public.jobs \
           ((payload #>> '{EmbeddingGeneration,claim_id}')) \
           WHERE job_type = 'embedding_generation' AND state = 'pending'",
        "SET LOCAL ROLE epigraph_maintenance",
        // The function's own planner setting, read from the catalog.
        "SELECT set_config(split_part(s, '=', 1), split_part(s, '=', 2), true) \
           FROM pg_proc p, unnest(p.proconfig) s \
          WHERE p.oid = 'public.epigraph_enqueue_claim_embedding_on_return()'::regprocedure \
            AND s LIKE 'enable%'",
    ] {
        sqlx::query(stmt).execute(&mut *tx).await.expect(stmt);
    }
    let mut conditions = Vec::new();
    for sql in [&look_up, &bare] {
        let plan = sqlx::query_scalar::<_, String>(&format!("EXPLAIN (COSTS OFF) {sql}"))
            .fetch_all(&mut *tx)
            .await
            .expect("explain")
            .join("\n");
        let probe = plan
            .lines()
            .any(|l| l.contains("Index Cond:") && l.contains("payload"));
        conditions.push((probe, plan));
    }
    assert!(conditions[0].0, "480's look-up:\n{}", conditions[0].1);
    assert!(!conditions[1].0, "CALIBRATION:\n{}", conditions[1].1);
}

/// 480's half of the divergence pin above: its WHEN is `EMBEDDABLE_POPULATION`
/// (less the seal) of the new row, which has no vector, and not all of it of the
/// old row; its body re-checks every clause at COMMIT; and its columns are all
/// the ones the const reads. When this fails, re-state the trigger and its
/// function in a new migration, in the same change as the const.
#[sqlx::test(migrations = "../../migrations")]
async fn the_return_trigger_reads_the_embeddable_population_of_both_rows(pool: PgPool) {
    let Population { columns, kept, .. } = population(&pool).await;
    let on = |row: &str, clauses: &[String]| {
        clauses
            .iter()
            .map(|c| qualify(c, &columns, row))
            .collect::<Vec<_>>()
            .join(" AND ")
    };
    let when = |old: &[String]| {
        format!(
            "NEW.embedding IS NULL AND {} AND ({}) IS NOT TRUE",
            on("NEW.", &kept),
            on("OLD.", old)
        )
    };
    let expected = deparsed_when(&pool, "UPDATE", &when(&kept))
        .await
        .expect("a WHEN built from EMBEDDABLE_POPULATION compiles");
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t \
          WHERE t.tgrelid = 'public.claims'::regclass \
            AND t.tgname = 'claims_enqueue_embedding_on_return'",
    )
    .fetch_one(&pool)
    .await
    .expect("the trigger exists");
    let actual = when_of(&def);
    assert_eq!(actual, expected, "480's WHEN has drifted from the const");
    let short = deparsed_when(&pool, "UPDATE", &when(&kept[..kept.len() - 1]))
        .await
        .expect("a shorter WHEN compiles");
    assert_ne!(actual, short, "CALIBRATION: a dropped clause shows");

    let read = on("NEW.", &kept);
    for column in &columns {
        let named = read.match_indices(&format!("NEW.{column}")).any(|(i, m)| {
            !read[i + m.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        });
        assert_eq!(
            named,
            ["is_current", "labels", "properties"].contains(&column.as_str()),
            "{column}: the trigger must fire on every column the const reads"
        );
    }
    assert_body_rechecks_the_population(&pool, "epigraph_enqueue_claim_embedding_on_return").await;
}

/// The statement of 480 that starts with `start`, up to and with `end`.
fn statement_480(start: &str, end: &str) -> String {
    let (_, rest) = MIGRATION_480.split_once(start).expect(start);
    let (body, _) = rest.split_once(end).expect(end);
    format!("{start}{body}{end}")
}

/// 480 over an index of its name that is already there: one built by hand from
/// the file's own statements, as the deploy notes say, is kept as it is; the
/// same one INVALID, and valid ones with another definition, are refused with
/// what to do, and nothing is changed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_index_built_beforehand_is_kept_only_when_it_is_valid_and_the_same(pool: PgPool) {
    const INDEX: &str = "jobs_pending_claim_embedding_idx";
    const OID: &str = "SELECT 'public.jobs_pending_claim_embedding_idx'::regclass::oid::int8";
    const APPLIED: &str = "SELECT to_regprocedure( \
           'public.epigraph_enqueue_claim_embedding_on_return()') IS NOT NULL";
    let accessor = statement_480(
        "CREATE OR REPLACE FUNCTION public.epigraph_embedding_job_claim_id",
        "$$;",
    );
    let create = statement_480("CREATE INDEX jobs_pending_claim_embedding_idx\n", ";");
    let by_hand = create.replace("CREATE INDEX", "CREATE INDEX CONCURRENTLY");
    let invalid = format!(
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'public.{INDEX}'::regclass"
    );
    let unique = create.replace("CREATE INDEX", "CREATE UNIQUE INDEX");
    let other_state = create.replace("'pending'", "'running'");
    let other_key = format!("CREATE INDEX {INDEX} ON public.jobs (id)");
    let other_table = format!("CREATE INDEX {INDEX} ON public.claims (id)");
    let not_an_index = format!("CREATE VIEW public.{INDEX} AS SELECT 1 AS one");
    let cases: [(&str, Vec<&str>, bool); 7] = [
        ("built by hand", vec![&by_hand], true),
        ("INVALID", vec![&by_hand, &invalid], false),
        ("unique", vec![&unique], false),
        ("another predicate", vec![&other_state], false),
        ("another key", vec![&other_key], false),
        ("another table", vec![&other_table], false),
        ("not an index", vec![&not_an_index], false),
    ];
    for (name, setup, accepted) in cases {
        sqlx::raw_sql(UNDO_480).execute(&pool).await.expect("undo");
        for sql in std::iter::once(accessor.as_str()).chain(setup) {
            // One statement a call: CONCURRENTLY refuses a transaction block.
            sqlx::raw_sql(sql).execute(&pool).await.expect(name);
        }
        let before: i64 = sqlx::query_scalar(OID).fetch_one(&pool).await.expect(name);
        let mut tx = pool.begin().await.expect("begin");
        let run = sqlx::raw_sql(MIGRATION_480).execute(&mut *tx).await;
        if accepted {
            run.unwrap_or_else(|e| panic!("{name}: {e}"));
            tx.commit().await.expect("commit");
        } else {
            let e = run.expect_err(name);
            let e = e.as_database_error().expect("a database error");
            assert_eq!(e.code().as_deref(), Some("55000"), "{name}: {e}");
            assert!(e.message().contains("INVALID"), "{name}: {e}");
            let hint = e
                .downcast_ref::<sqlx::postgres::PgDatabaseError>()
                .hint()
                .unwrap_or_default();
            assert!(
                hint.contains("DROP INDEX CONCURRENTLY public.jobs_pending_claim_embedding_idx"),
                "{name}: {hint}"
            );
            tx.rollback().await.expect("rollback");
        }
        let after: i64 = sqlx::query_scalar(OID).fetch_one(&pool).await.expect(name);
        assert_eq!(after, before, "{name}: the relation found is left alone");
        let applied: bool = sqlx::query_scalar(APPLIED)
            .fetch_one(&pool)
            .await
            .expect(name);
        assert_eq!(applied, accepted, "{name}");
        if name == "not an index" {
            sqlx::raw_sql(&format!("DROP VIEW public.{INDEX}"))
                .execute(&pool)
                .await
                .expect(name);
        }
    }

    // And with none there, 480 builds its own, which is that same index.
    sqlx::raw_sql(UNDO_480).execute(&pool).await.expect("undo");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(MIGRATION_480)
        .execute(&mut *tx)
        .await
        .expect("480 on its own");
    tx.commit().await.expect("commit");
    let valid: bool = sqlx::query_scalar(
        "SELECT indisvalid FROM pg_index \
          WHERE indexrelid = 'public.jobs_pending_claim_embedding_idx'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("480's index");
    assert!(valid);
}

/// The undo takes 480 out and only 480, and can be run again.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_removes_the_return_trigger_and_keeps_the_insert_one(pool: PgPool) {
    let scoped = app_role_scoped(&pool).await;
    let who = author(&pool, "return-undo").await;
    let claim = retired_claim(&pool, &scoped, &who, "return: undone").await;
    for _ in 0..2 {
        sqlx::raw_sql(UNDO_480).execute(&pool).await.expect("undo");
    }
    commit_update(&scoped, &who.2, claim, CURRENT).await;
    assert_eq!(job_count(&pool, claim).await, 0, "480's trigger is gone");
    let inserted = commit_claim(&scoped, &who.2, who.0, who.1, "undo", &Row::PLAIN).await;
    assert_eq!(job_count(&pool, inserted).await, 1, "375's is not");
    let left: (bool, bool, bool) = sqlx::query_as(
        "SELECT to_regprocedure('public.epigraph_enqueue_claim_embedding_on_return()') IS NULL, \
                to_regclass('public.jobs_pending_claim_embedding_idx') IS NULL, \
                to_regprocedure('public.epigraph_embedding_job_claim_id(jsonb)') IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert_eq!(left, (true, true, true));
}
