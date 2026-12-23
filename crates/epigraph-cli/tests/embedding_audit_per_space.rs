//! `embedding_audit` reports `live_missing`, `stale_present` and
//! `sealed_with_embedding` for each embedding space on its own (backlog
//! e54da21d).
//!
//! The fixture gives every space a DIFFERENT number for every audit, so an
//! audit that read another space's store, or summed two spaces, cannot pass.
//! The stale and sealed rows are refused by the schema's guards, so they are
//! written with triggers off (`session_replication_role = replica`) and, for
//! the columns' CHECK, with the constraint dropped: the audit exists to find
//! exactly the rows that got past the guards.
//!
//! The default space's `live_missing` is also compared with the statement in
//! CLAUDE.md, "Auditing the gap", read from the file and executed.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::process::Command;

use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_embedding_audit");
const SMALL: Uuid = uuid::uuid!("0d01ec9b-2228-46e1-a944-7325d8df81e0");

fn vector(dim: usize) -> String {
    format!("[{}]", vec!["0.5"; dim].join(","))
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'embedding-audit', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, true) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn set_column(pool: &PgPool, claim: Uuid, column: &str, dim: usize) {
    sqlx::query(&format!(
        "UPDATE claims SET {column} = $2::vector WHERE id = $1"
    ))
    .bind(claim)
    .bind(vector(dim))
    .execute(pool)
    .await
    .expect("set column");
}

async fn store(pool: &PgPool, claim: Uuid, space: Uuid, dim: usize) {
    sqlx::query(
        "INSERT INTO claim_embeddings (claim_id, space_id, vector) VALUES ($1, $2, $3::vector)",
    )
    .bind(claim)
    .bind(space)
    .bind(vector(dim))
    .execute(pool)
    .await
    .expect("store vector");
}

/// Run `sql` with `$1 = claim`, no trigger firing.
async fn past_the_guards(pool: &PgPool, sql: &str, claim: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query(sql)
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("write past the guards");
    tx.commit().await.expect("commit");
}

const RETIRE: &str = "UPDATE claims SET is_current = false WHERE id = $1";
const SEAL: &str = "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                                  encrypted_content) \
                    SELECT id, owner_group_id, 0, 'fully_private', decode('0badc0de', 'hex') \
                      FROM claims WHERE id = $1";

const SEAL_EVIDENCE: &str = "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, \
                                                              privacy_tier, encrypted_content) \
                             SELECT id, owner_group_id, 0, 'fully_private', \
                                    decode('0badc0de', 'hex') \
                               FROM evidence WHERE id = $1";

async fn cancel_outbox(pool: &PgPool) {
    sqlx::query(
        "UPDATE jobs SET state = 'cancelled' \
          WHERE job_type = 'embedding_generation' AND state = 'pending'",
    )
    .execute(pool)
    .await
    .expect("cancel the outbox jobs");
}

async fn audit(pool: &PgPool) -> (Option<i32>, Value, String) {
    let url = viewer_fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .current_dir(std::env::temp_dir())
        .arg("--json")
        .output()
        .expect("run embedding_audit");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {stderr}"));
    (out.status.code(), json, stderr)
}

/// `(live_missing, stale_present, sealed_with_embedding)` of `space`.
fn numbers(report: &Value, space: &str) -> (Option<i64>, i64, i64) {
    let row = report
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["space"] == space)
        .unwrap_or_else(|| panic!("no {space} in {report}"));
    (
        row["live_missing"].as_i64(),
        row["stale_present"].as_i64().expect("stale"),
        row["sealed_with_embedding"].as_i64().expect("sealed"),
    )
}

async fn claude_md_live_missing(pool: &PgPool) -> i64 {
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CLAUDE.md"))
        .expect("read CLAUDE.md");
    let marker = "### Auditing the gap\n\n```sql\n";
    let start = doc.find(marker).expect("audit block") + marker.len();
    let end = doc[start..].find("FROM claims;").expect("statement end") + start;
    sqlx::query(&format!("{}FROM claims", &doc[start..end]))
        .fetch_one(pool)
        .await
        .expect("CLAUDE.md audit runs")
        .get("live_missing")
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_space_reports_its_own_missing_stale_and_sealed_vectors(pool: PgPool) {
    sqlx::query("ALTER TABLE claims DROP CONSTRAINT chk_deprecated_no_embedding")
        .execute(&pool)
        .await
        .expect("drop the CHECK");
    let agent = seed_agent(&pool).await;
    let local: Uuid = sqlx::query_scalar(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
         VALUES (gen_random_uuid(), 'local-8', 'local', 'test-model', 8, 'sha256:00') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("register space");

    let mut c = Vec::new();
    for i in 0..14 {
        c.push(seed_claim(&pool, agent, &format!("audit claim {i}")).await);
    }
    // Owed nothing in any space, whatever else holds.
    let telemetry = seed_claim(&pool, agent, "audit telemetry").await;
    sqlx::query("UPDATE claims SET labels = ARRAY['telemetry'] WHERE id = $1")
        .bind(telemetry)
        .execute(&pool)
        .await
        .expect("label telemetry");

    // Vectors: 9 in the default column, 5 in the 3072 column, 7 in local-8.
    for claim in &c[0..9] {
        set_column(&pool, *claim, "embedding", 1536).await;
    }
    for claim in &c[0..5] {
        set_column(&pool, *claim, "embedding_3072", 3072).await;
    }
    for claim in c[0..4].iter().chain(&c[6..9]) {
        store(&pool, *claim, local, 8).await;
    }
    // A row of the default space's id does not fill the gap in its column, but
    // it is stale (c12) or sealed (c13) like any other vector of the space.
    for i in [9, 12, 13] {
        store(&pool, c[i], SMALL, 1536).await;
    }

    // Stale: c5 and c12 (default only), c0 and c1 (all three). Sealed: c2 (all
    // three), c4 (default and 3072), c6, c7 and c8 (default and local-8), c13
    // (default only).
    for i in [0, 1, 5, 12] {
        past_the_guards(&pool, RETIRE, c[i]).await;
    }
    for i in [2, 4, 6, 7, 8, 13] {
        past_the_guards(&pool, SEAL, c[i]).await;
    }
    cancel_outbox(&pool).await;

    let (code, report, stderr) = audit(&pool).await;
    // Live and embeddable: c3, c9, c10, c11. Only c3 has a vector, in every
    // space.
    assert_eq!(
        numbers(&report, "openai-3-small-1536"),
        (Some(3), 4, 6),
        "{report}"
    );
    assert_eq!(
        numbers(&report, "openai-3-large-3072"),
        (Some(3), 2, 2),
        "{report}"
    );
    assert_eq!(numbers(&report, "local-8"), (Some(3), 2, 4), "{report}");
    assert_eq!(code, Some(3), "a sealed vector fails the run: {stderr}");
    assert_eq!(claude_md_live_missing(&pool).await, 3);
}

/// `live_missing` differs per space too, a pending restoration excuses the
/// default space alone (that job writes only its column), a retired space is
/// owed nothing, and a report with no sealed vector exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn live_missing_is_counted_against_the_space_s_own_store(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for (name, retired) in [("local-8", false), ("old-8", true)] {
        sqlx::query(
            "INSERT INTO embedding_spaces \
                 (id, name, provider, model, dimension, weights_hash, retired_at) \
             VALUES (gen_random_uuid(), $1, 'local', 'test-model', 8, 'sha256:00', \
                     CASE WHEN $2 THEN now() END)",
        )
        .bind(name)
        .bind(retired)
        .execute(&pool)
        .await
        .expect("register space");
    }
    let local: Uuid = sqlx::query_scalar("SELECT id FROM embedding_spaces WHERE name = 'local-8'")
        .fetch_one(&pool)
        .await
        .expect("local id");
    let mut c = Vec::new();
    for i in 0..6 {
        c.push(seed_claim(&pool, agent, &format!("gap claim {i}")).await);
    }
    set_column(&pool, c[0], "embedding", 1536).await;
    set_column(&pool, c[0], "embedding_3072", 3072).await;
    set_column(&pool, c[1], "embedding_3072", 3072).await;
    set_column(&pool, c[2], "embedding_3072", 3072).await;
    for claim in &c[0..4] {
        store(&pool, *claim, local, 8).await;
    }
    cancel_outbox(&pool).await;
    // c5's restoration is pending again.
    sqlx::query(
        "UPDATE jobs SET state = 'pending' WHERE job_type = 'embedding_generation' \
            AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(c[5])
    .execute(&pool)
    .await
    .expect("pending restoration");

    let (code, report, stderr) = audit(&pool).await;
    assert_eq!(
        numbers(&report, "openai-3-small-1536"),
        (Some(4), 0, 0),
        "{report}"
    );
    assert_eq!(
        numbers(&report, "openai-3-large-3072"),
        (Some(3), 0, 0),
        "{report}"
    );
    assert_eq!(numbers(&report, "local-8"), (Some(2), 0, 0), "{report}");
    assert_eq!(numbers(&report, "old-8"), (None, 0, 0), "{report}");
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(claude_md_live_missing(&pool).await, 4);
}

/// A sealed evidence row that kept its vector fails the run on its own, with
/// no sealed claim anywhere, and is counted in the space whose column holds
/// it. A claim of a plan that opted out of embedding is owed no vector.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_evidence_fails_the_run_and_an_opted_out_plan_is_owed_nothing(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let owed = seed_claim(&pool, agent, "an ordinary claim").await;
    let opted_out = seed_claim(&pool, agent, "a step of an opted-out plan").await;
    let workflow: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, embed_opt_out) \
         VALUES (gen_random_uuid(), 'opted-out', 0, 'g', '{}'::jsonb, true) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed workflow");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(workflow)
    .bind(opted_out)
    .execute(&pool)
    .await
    .expect("executes edge");
    // Two evidence rows with a vector, one of them sealed.
    let mut evidence = Vec::new();
    for text in ["sealed evidence", "plain evidence"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content, embedding) \
             VALUES ($1, 'document', sha256($2::bytea), $2, $3::vector) RETURNING id",
        )
        .bind(owed)
        .bind(text)
        .bind(vector(1536))
        .fetch_one(&pool)
        .await
        .expect("seed evidence");
        evidence.push(id);
    }
    past_the_guards(&pool, SEAL_EVIDENCE, evidence[0]).await;
    cancel_outbox(&pool).await;

    let (code, report, stderr) = audit(&pool).await;
    for (space, sealed) in [("openai-3-small-1536", 1), ("openai-3-large-3072", 0)] {
        assert_eq!(
            numbers(&report, space),
            (Some(1), 0, 0),
            "{space}: {report}"
        );
        let row = report
            .as_array()
            .expect("array")
            .iter()
            .find(|r| r["space"] == space)
            .expect("space");
        assert_eq!(row["sealed_evidence_with_embedding"], sealed, "{report}");
    }
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(claude_md_live_missing(&pool).await, 1);
}

fn sealed_evidence(report: &Value, space: &str) -> Value {
    report
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["space"] == space)
        .unwrap_or_else(|| panic!("no {space} in {report}"))["sealed_evidence_with_embedding"]
        .clone()
}

/// A sealed evidence row with a vector in the per-space evidence store fails
/// the run, and is counted in the space that holds it.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_evidence_in_a_stored_space_fails_the_run(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let claim = seed_claim(&pool, agent, "the claim of two figures").await;
    let mut spaces = Vec::new();
    for name in ["image-8", "other-8"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO embedding_spaces \
                 (id, name, provider, model, dimension, weights_hash, holds) \
             VALUES (gen_random_uuid(), $1, 'local', 'test-model', 8, 'sha256:00', 'evidence') \
             RETURNING id",
        )
        .bind(name)
        .fetch_one(&pool)
        .await
        .expect("register space");
        spaces.push(id);
    }
    let mut evidence = Vec::new();
    for text in ["sealed figure", "plain figure"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
             VALUES ($1, 'document', sha256($2::bytea), $2) RETURNING id",
        )
        .bind(claim)
        .bind(text)
        .fetch_one(&pool)
        .await
        .expect("seed evidence");
        evidence.push(id);
    }
    past_the_guards(&pool, SEAL_EVIDENCE, evidence[0]).await;
    cancel_outbox(&pool).await;

    let (code, report, stderr) = audit(&pool).await;
    assert_eq!(sealed_evidence(&report, "image-8"), 0, "{report}");
    assert_eq!(code, Some(0), "{stderr}");

    // Both rows in image-8, the plain one alone in other-8.
    for (id, space) in [
        (evidence[0], spaces[0]),
        (evidence[1], spaces[0]),
        (evidence[1], spaces[1]),
    ] {
        past_the_guards(
            &pool,
            &format!(
                "INSERT INTO evidence_embeddings \
                     (evidence_id, space_id, vector, owner_group_id, visibility) \
                 SELECT id, '{space}'::uuid, '{}'::vector, owner_group_id, visibility \
                   FROM evidence WHERE id = $1",
                vector(8)
            ),
            id,
        )
        .await;
    }
    let (code, report, stderr) = audit(&pool).await;
    for (space, sealed) in [
        ("image-8", 1),
        ("other-8", 0),
        ("openai-3-small-1536", 0),
        ("openai-3-large-3072", 0),
    ] {
        assert_eq!(sealed_evidence(&report, space), sealed, "{space}: {report}");
    }
    assert_eq!(code, Some(3), "{stderr}");
}

/// A space that holds evidence (migration 449's `jina-v4-1024`) is owed no
/// vector for any claim, while each claim space still reports the claim it
/// misses.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evidence_space_is_owed_no_claim_vector(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    seed_claim(&pool, agent, "a claim with no vector anywhere").await;
    cancel_outbox(&pool).await;

    let (code, report, stderr) = audit(&pool).await;
    assert_eq!(numbers(&report, "jina-v4-1024"), (None, 0, 0), "{report}");
    let image = report
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["space"] == "jina-v4-1024")
        .expect("the image space");
    assert_eq!(image["store"], "evidence_embeddings", "{report}");
    for space in ["openai-3-small-1536", "openai-3-large-3072"] {
        assert_eq!(
            numbers(&report, space),
            (Some(1), 0, 0),
            "{space}: {report}"
        );
    }
    assert_eq!(code, Some(0), "{stderr}");
}
