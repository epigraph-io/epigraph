//! `epigraph-operator` operator-binding commands (migration 122), driven through
//! the real binary against a `#[sqlx::test]` database migrated 001 -> head, on
//! the dedicated maintenance DSN variable only.
//!
//! * `link`: a LIVE link for one agent, by id or by the `(model, prompt hash)`
//!   identity a stdio `epigraph-mcp` derives, refusing a non-human operator and
//!   an agent that is an OAuth principal.
//!
//! Each test names the mutation it was verified against in its doc.

mod viewer_fixture;

use sqlx::PgPool;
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
}

async fn run_op(pool: &PgPool, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env_remove("EPIGRAPH_OPERATOR_LINK_ENFORCEMENT")
        .env(DSN_ENV, url)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// A registered HUMAN OPERATOR (active human client + registry row).
async fn make_human(pool: &PgPool, agent: Uuid) {
    fixture::make_human_operator(pool, agent).await;
}

async fn link_row(pool: &PgPool, agent: Uuid) -> Option<(Uuid, bool)> {
    sqlx::query_as("SELECT operator_id, retired FROM operator_links WHERE agent_id = $1")
        .bind(agent)
        .fetch_optional(pool)
        .await
        .expect("link row")
}

// ─────────────────────────────────────────────────────────────────────────────
// link
// ─────────────────────────────────────────────────────────────────────────────

/// A host links a fleet identity BEFORE its first start: the dry run writes
/// nothing (not even the agent row), `--apply` creates the agent exactly as
/// `epigraph-mcp` would (same public key, `mcp-agent`, LLM provenance) and
/// records a live link, and a re-run is an idempotent success.
///
/// Verified to fail: the dry run committing its transaction -> the "nothing
/// written" assertions fail.
#[sqlx::test(migrations = "../../migrations")]
async fn link_binds_an_llm_identity_before_its_first_start(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let model = "binding-cli-model";
    let hash = "ef".repeat(32);
    let key = epigraph_crypto::keypair_from_llm_agent_prehashed(model, &hash).public_key();
    let agent_of_key = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM agents WHERE public_key = $1")
                .bind(key.to_vec())
                .fetch_optional(&pool)
                .await
                .expect("agent by key")
        }
    };
    let human_s = human.to_string();
    let args = [
        "link",
        "--agent-model",
        model,
        "--agent-system-prompt-hash",
        hash.as_str(),
        "--operator",
        human_s.as_str(),
    ];

    let dry = run_op(&pool, &args).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("WOULD BE LINKED-LIVE"),
        "{}",
        dry.show()
    );
    assert!(
        agent_of_key().await.is_none(),
        "a dry run must not create the agent:\n{}",
        dry.show()
    );

    let mut apply_args = args.to_vec();
    apply_args.push("--apply");
    let applied = run_op(&pool, &apply_args).await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert!(applied.stdout.contains("LINKED-LIVE"), "{}", applied.show());
    let agent = agent_of_key()
        .await
        .expect("--apply creates the agent under the derived key");
    assert_eq!(link_row(&pool, agent).await, Some((human, false)));
    let (name, llm_model): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT display_name, properties->>'llm_model' FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("agent row");
    assert_eq!(name.as_deref(), Some("mcp-agent"));
    assert_eq!(llm_model.as_deref(), Some(model));
    // Backlog bfc2eff8: the unkeyed LLM identity's key is BLAKE3 of public
    // inputs (model, prompt hash), so the row is an identifier that no
    // signature path accepts.
    let key_kind: String = sqlx::query_scalar("SELECT key_kind::text FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("key_kind");
    assert_eq!(key_kind, "seed-derived");
    let binding: Option<String> = sqlx::query_scalar("SELECT public.epigraph_author_binding($1)")
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("binding");
    assert_eq!(binding.as_deref(), Some("live_link"));

    let again = run_op(&pool, &apply_args).await;
    assert_eq!(again.code, 0, "a re-run is idempotent: {}", again.show());
}

/// The operator must be a HUMAN operator; a live link to anything else binds
/// nobody to a human. Nothing is written.
///
/// Verified to fail: the human-operator refusal removed -> the link is recorded
/// and the command exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn link_refuses_an_operator_that_is_not_human(pool: PgPool) {
    let (not_human, _) = fixture::seed_agent_with_group(&pool, "not-human").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "agent").await;
    let r = run_op(
        &pool,
        &[
            "link",
            "--agent",
            &agent.to_string(),
            "--operator",
            &not_human.to_string(),
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("is not a human operator"), "{}", r.show());
    assert_eq!(link_row(&pool, agent).await, None, "nothing may be linked");
}

/// An agent that is an OAuth principal is refused: any link would cost it its
/// HTTP tokens (operated agents are stdio-only), which is an operator decision.
///
/// Verified to fail: the OAuth-principal refusal removed -> linked, exit 0.
#[sqlx::test(migrations = "../../migrations")]
async fn link_refuses_an_agent_that_is_an_oauth_principal(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (service, _) = fixture::seed_agent_with_group(&pool, "service").await;
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'binding cli service', 'service', ARRAY['claims:write'], 'active', $2, \
                 'Example', 'ops@example.invalid')",
    )
    .bind(format!("service-{service}"))
    .bind(service)
    .execute(&pool)
    .await
    .expect("service client");
    let r = run_op(
        &pool,
        &[
            "link",
            "--agent",
            &service.to_string(),
            "--operator",
            &human.to_string(),
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("OAuth client"), "{}", r.show());
    assert_eq!(
        link_row(&pool, service).await,
        None,
        "nothing may be linked"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// arm-operator-binding
// ─────────────────────────────────────────────────────────────────────────────

async fn armed(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM operator_binding_arming)")
        .fetch_one(pool)
        .await
        .expect("armed read")
}

/// A `('public', group)` claim by `agent`, straight into the table.
async fn insert_claim(pool: &PgPool, agent: Uuid, group: Uuid) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("binding cli probe {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await?;
    Ok(id)
}

/// Arming is one-way, so the census comes first: a dry run lists the unbound
/// recent writer and arms nothing; `--apply` REFUSES (exit 1, nothing armed)
/// while one exists; `--allow-unbound-writers` arms, after which that writer is
/// refused OPL01; a re-run reports ALREADY-ARMED.
///
/// Verified to fail: the unbound-writer refusal removed from `arm::run` ->
/// the plain `--apply` arms and the test fails.
#[sqlx::test(migrations = "../../migrations")]
async fn arm_refuses_while_an_unbound_agent_wrote_recently(pool: PgPool) {
    let (unbound, group) = fixture::seed_agent_with_group(&pool, "unbound").await;
    insert_claim(&pool, unbound, group)
        .await
        .expect("unarmed: an unbound author still writes");
    let unbound_s = unbound.to_string();

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains(&format!("UNBOUND\t{unbound_s}\t1 claim(s)")),
        "{}",
        dry.show()
    );
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert!(!armed(&pool).await, "a dry run must not arm");

    let refused = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert_eq!(refused.code, 1, "{}", refused.show());
    assert!(refused.stdout.contains("REFUSED"), "{}", refused.show());
    assert!(!armed(&pool).await, "a refused --apply must not arm");

    let forced = run_op(
        &pool,
        &["arm-operator-binding", "--apply", "--allow-unbound-writers"],
    )
    .await;
    assert_eq!(forced.code, 0, "{}", forced.show());
    assert!(forced.stdout.contains("ARMED"), "{}", forced.show());
    assert!(armed(&pool).await);
    let e = insert_claim(&pool, unbound, group)
        .await
        .expect_err("armed: the unbound writer is refused");
    assert_eq!(
        e.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref(),
        Some("OPL01"),
        "{e}"
    );

    let again = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(again.stdout.contains("ALREADY-ARMED"), "{}", again.show());
}

/// With every recent writer bound, `--apply` arms without an override.
#[sqlx::test(migrations = "../../migrations")]
async fn arm_arms_when_every_recent_writer_is_bound(pool: PgPool) {
    let (human, group) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    insert_claim(&pool, human, group)
        .await
        .expect("the human writes");
    let r = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        r.show()
    );
    assert!(armed(&pool).await);
    insert_claim(&pool, human, group)
        .await
        .expect("armed: the human still writes");
}

/// A `('public', group)` claim by `agent` written `age_days` ago together with
/// its author's `AUTHORED` edge, in ONE transaction, as the submit paths write
/// a claim (both rows carry that transaction's timestamp).
async fn submitted_claim(pool: &PgPool, agent: Uuid, group: Uuid, age_days: i32) -> Uuid {
    claim_with_authored_edge(pool, agent, agent, "submit_claim", group, age_days).await
}

/// A `('public', group)` claim authored as `author`, written `age_days` ago
/// together with ONE `AUTHORED` edge from `edge_source` carrying `{"tool":
/// tool}`, in ONE transaction (both rows carry that transaction's timestamp).
/// With `edge_source != author` this is the #600 shape: a claim written under
/// another author, the calling agent recorded by the edge.
async fn claim_with_authored_edge(
    pool: &PgPool,
    author: Uuid,
    edge_source: Uuid,
    tool: &str,
    group: Uuid,
    age_days: i32,
) -> Uuid {
    let agent = author;
    let id = Uuid::new_v4();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, created_at, updated_at) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, \
                 now() - make_interval(days => $6), now() - make_interval(days => $6))",
    )
    .bind(id)
    .bind(format!("census probe {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .bind(age_days)
    .execute(&mut *tx)
    .await
    .expect("seed claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, created_at) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', jsonb_build_object('tool', $4::text), \
                 now() - make_interval(days => $3))",
    )
    .bind(edge_source)
    .bind(id)
    .bind(age_days)
    .bind(tool)
    .execute(&mut *tx)
    .await
    .expect("seed the author's AUTHORED edge");
    tx.commit().await.expect("commit");
    id
}

/// `actor` supersedes `old` (the act AND the edge migration, on this
/// privileged pool), as the request paths and their cascade do. Returns the
/// successor in the shape the census must see through: the retired claim's
/// own `AUTHORED` edge sitting on the successor beside the actor's act edge.
///
/// Since ruling R-133 (supersede SPEC §11 K1, SF-23) the cascade no longer
/// makes that shape: an agent's `AUTHORED` stays on the retired claim, which
/// the first calibration checks. Earlier cascades did move it, and K1 is
/// forward-only (no history repair), so successors carrying their inherited
/// author's moved edge remain in existing data. The helper therefore re-creates
/// it exactly as the old cascade's re-point did (`UPDATE ... SET target_id`,
/// the edge's own `created_at` kept), and the second calibration checks it.
/// Partly inverted by R-133: this helper used to assert that the cascade moved
/// the edge itself.
async fn supersede_as(pool: &PgPool, old: Uuid, author: Uuid, actor: Uuid) -> Uuid {
    let new = supersede_raw(pool, old, actor).await;
    let authored_into = |claim: Uuid| async move {
        let mut sources: Vec<Uuid> = sqlx::query_scalar(
            "SELECT source_id FROM edges WHERE relationship = 'AUTHORED' AND target_id = $1",
        )
        .bind(claim)
        .fetch_all(pool)
        .await
        .expect("AUTHORED edges");
        sources.sort();
        sources
    };
    assert_eq!(
        (authored_into(old).await, authored_into(new).await),
        (vec![author], vec![actor]),
        "calibration (R-133): the author's edge stays on the retired claim, the successor \
         carries only the actor's act edge"
    );
    let moved = sqlx::query(
        "UPDATE edges SET target_id = $2 \
          WHERE target_id = $1 AND source_id = $3 AND source_type = 'agent' \
            AND relationship = 'AUTHORED'",
    )
    .bind(old)
    .bind(new)
    .bind(author)
    .execute(pool)
    .await
    .expect("re-create the pre-R-133 shape")
    .rows_affected();
    assert_eq!(moved, 1, "exactly the author's own edge");
    let mut want = vec![author, actor];
    want.sort();
    assert_eq!(
        authored_into(new).await,
        want,
        "calibration: the successor carries the actor's edge AND the author's migrated one"
    );
    new
}

/// `actor` supersedes `old` (the act AND the edge migration, on this
/// privileged pool), with no calibration: the second hop of a chain, whose
/// successor's edges the census tests themselves are about.
async fn supersede_raw(pool: &PgPool, old: Uuid, actor: Uuid) -> Uuid {
    let (new, _) = epigraph_db::ClaimRepository::supersede(
        pool,
        epigraph_core::ClaimId::from_uuid(old),
        &format!("a restatement of {old}"),
        epigraph_core::TruthValue::clamped(0.6),
        "census probe",
        epigraph_db::SupersedeActor::new(actor, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    new
}

/// Backlog 73085534 (ruling R-23): a supersession's successor is counted for
/// the agent that PERFORMED it. A bound human authored the claim; an unbound
/// agent superseded it. The successor inherits the human's author id (and the
/// human's own `AUTHORED` edge, moved by the cascade), so attributing by
/// author hid the unbound writer that arming would refuse.
#[sqlx::test(migrations = "../../migrations")]
async fn census_counts_the_agent_that_superseded_not_the_inherited_author(pool: PgPool) {
    let (human, group) = fixture::seed_agent_with_group(&pool, "census-human").await;
    make_human(&pool, human).await;
    let (unbound, _) = fixture::seed_agent_with_group(&pool, "census-actor").await;
    let old = submitted_claim(&pool, human, group, 0).await;
    supersede_as(&pool, old, human, unbound).await;

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("UNBOUND-RECENT-WRITERS\t1"),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout
            .contains(&format!("UNBOUND\t{unbound}\t1 claim(s)")),
        "the superseding agent is a live writer: {}",
        dry.show()
    );
}

/// The converse: an unbound author whose last claim is older than the window
/// is NOT a live writer because a bound human superseded that claim today.
/// Attributing the successor to its inherited author listed the quiet author
/// and refused `--apply`.
#[sqlx::test(migrations = "../../migrations")]
async fn census_does_not_count_an_inherited_author_as_a_live_writer(pool: PgPool) {
    let (quiet, group) = fixture::seed_agent_with_group(&pool, "census-quiet-author").await;
    let (human, _) = fixture::seed_agent_with_group(&pool, "census-human").await;
    make_human(&pool, human).await;
    let old = submitted_claim(&pool, quiet, group, 60).await;
    supersede_as(&pool, old, quiet, human).await;

    let r = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert!(
        !r.stdout.contains(&quiet.to_string()),
        "the quiet author wrote nothing in the window: {}",
        r.show()
    );
    assert!(
        r.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        r.show()
    );
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(armed(&pool).await, "nothing unbound wrote, so --apply arms");
}

/// Backlog 73085534 (ruling R-23) across a CHAIN: the quiet author's 60-day-old
/// claim is superseded twice today by the bound human. Both successors are the
/// human's writes. The second supersession must not strip the first act's
/// record off v1 (it used to move onto v2), or v1 falls back to its inherited
/// author and the quiet author is listed as a live writer again.
#[sqlx::test(migrations = "../../migrations")]
async fn census_does_not_count_an_inherited_author_after_a_chain_of_supersessions(pool: PgPool) {
    let (quiet, group) = fixture::seed_agent_with_group(&pool, "census-quiet-author").await;
    let (human, _) = fixture::seed_agent_with_group(&pool, "census-human").await;
    make_human(&pool, human).await;
    let v0 = submitted_claim(&pool, quiet, group, 60).await;
    let v1 = supersede_as(&pool, v0, quiet, human).await;
    supersede_raw(&pool, v1, human).await;

    let r = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert!(
        !r.stdout.contains(&quiet.to_string()),
        "the quiet author wrote nothing in the window: {}",
        r.show()
    );
    assert!(
        r.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        r.show()
    );
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(armed(&pool).await, "nothing unbound wrote, so --apply arms");
}

/// The converse chain: the unbound agent U restates the human's claim (v1),
/// then the human restates U's v1 (v2). U wrote v1, so U is a live writer; the
/// second supersession must not carry U's record onto v2 and drop U from the
/// census.
#[sqlx::test(migrations = "../../migrations")]
async fn census_still_counts_the_first_actor_of_a_chain_of_supersessions(pool: PgPool) {
    let (human, group) = fixture::seed_agent_with_group(&pool, "census-human").await;
    make_human(&pool, human).await;
    let (unbound, _) = fixture::seed_agent_with_group(&pool, "census-actor").await;
    let v0 = submitted_claim(&pool, human, group, 0).await;
    let v1 = supersede_as(&pool, v0, human, unbound).await;
    supersede_raw(&pool, v1, human).await;

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains(&format!("UNBOUND\t{unbound}\t1 claim(s)")),
        "U wrote v1: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("UNBOUND-RECENT-WRITERS\t1"),
        "{}",
        dry.show()
    );
}

/// Only a supersession's OWN act edge re-attributes a claim. A #600-shaped
/// claim (authored as the bound human S, its calling agent C recorded by an
/// `AUTHORED` edge in the same transaction) that is then marked a duplicate
/// gains a `supersedes` pointer, but no supersession wrote it: the census
/// keeps attributing it to its author, as for every other claim. The dedup's
/// repair is left deferred here (the act alone), the state in which the
/// claim's own edge is still on it.
#[sqlx::test(migrations = "../../migrations")]
async fn census_does_not_reattribute_a_marked_duplicate_to_its_calling_agent(pool: PgPool) {
    let (s, group) = fixture::seed_agent_with_group(&pool, "census-system-author").await;
    make_human(&pool, s).await;
    let (caller, _) = fixture::seed_agent_with_group(&pool, "census-600-caller").await;
    let canonical = submitted_claim(&pool, s, group, 0).await;
    let dup = claim_with_authored_edge(&pool, s, caller, "ingest_document", group, 0).await;

    let before = run_op(&pool, &["arm-operator-binding"]).await;
    assert!(
        before.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "CALIBRATION: the #600 claim is attributed to its author: {}",
        before.show()
    );
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::ClaimRepository::mark_duplicate_act_conn(
            &mut conn,
            epigraph_core::ClaimId::from_uuid(dup),
            epigraph_core::ClaimId::from_uuid(canonical),
        )
        .await
        .expect("the dedup's act");
    }
    let supersedes: Option<Uuid> =
        sqlx::query_scalar("SELECT supersedes FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .expect("the duplicate");
    assert_eq!(supersedes, Some(canonical), "CALIBRATION: marked");

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        !dry.stdout.contains(&caller.to_string()),
        "marking a duplicate is not a supersession by the claim's calling agent: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        dry.show()
    );
}

/// The act's edge is the one written in the act's OWN transaction. An
/// `AUTHORED` edge added onto the successor LATER (here by another unbound
/// agent C, even one carrying the act's tool and marker, as only a direct
/// database writer could) does not re-attribute it: the
/// census counts B, who superseded, and not C.
#[sqlx::test(migrations = "../../migrations")]
async fn census_ignores_an_authored_edge_added_after_the_act(pool: PgPool) {
    let (human, group) = fixture::seed_agent_with_group(&pool, "census-human").await;
    make_human(&pool, human).await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "census-actor-b").await;
    let (c, _) = fixture::seed_agent_with_group(&pool, "census-later-c").await;
    let v0 = submitted_claim(&pool, human, group, 0).await;
    let v1 = supersede_as(&pool, v0, human, b).await;
    // A later act-shaped edge, declared as the act declares it (migration 399
    // refuses the marker otherwise): the census must still not count it.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::SUPERSEDE_ACT_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the supersede act");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties, created_at) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', \
                 '{\"tool\": \"supersede_claim\", \"was_created\": true, \
                   \"supersede_act\": \"supersede_claim\"}', \
                 now() + interval '1 minute')",
    )
    .bind(c)
    .bind(v1)
    .execute(&mut *tx)
    .await
    .expect("a later AUTHORED edge from C");
    tx.commit().await.expect("commit");

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains(&format!("UNBOUND\t{b}\t1 claim(s)")),
        "B superseded: {}",
        dry.show()
    );
    assert!(
        !dry.stdout.contains(&c.to_string()),
        "C's later edge is not the act's: {}",
        dry.show()
    );
}

/// Only a claim that records a supersession (`supersedes` set) can be
/// re-attributed. A claim that supersedes nothing, authored as the bound
/// human S, whose same-transaction `AUTHORED` edge from C spells a
/// supersession tool, is still S's write: the edge's properties alone do not
/// make the claim a successor.
#[sqlx::test(migrations = "../../migrations")]
async fn census_does_not_reattribute_a_claim_that_supersedes_nothing(pool: PgPool) {
    let (s, group) = fixture::seed_agent_with_group(&pool, "census-plain-author").await;
    make_human(&pool, s).await;
    let (c, _) = fixture::seed_agent_with_group(&pool, "census-plain-caller").await;
    let plain = claim_with_authored_edge(&pool, s, c, "supersede_claim", group, 0).await;
    let supersedes: Option<Uuid> =
        sqlx::query_scalar("SELECT supersedes FROM claims WHERE id = $1")
            .bind(plain)
            .fetch_one(&pool)
            .await
            .expect("the claim");
    assert_eq!(supersedes, None, "CALIBRATION: no supersession");

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        !dry.stdout.contains(&c.to_string()),
        "a claim that supersedes nothing keeps its author: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        dry.show()
    );
}

/// The act's edge is told apart by its reserved marker (`supersede_act`), not
/// by its `tool` spelling, which any edge writer can set. A marked duplicate
/// (it carries a `supersedes` pointer) whose same-transaction `AUTHORED` edge
/// from C spells `tool = supersede_claim` without the marker is still its
/// author's write.
#[sqlx::test(migrations = "../../migrations")]
async fn census_does_not_take_a_tool_spelling_for_the_act_marker(pool: PgPool) {
    let (s, group) = fixture::seed_agent_with_group(&pool, "census-spelled-author").await;
    make_human(&pool, s).await;
    let (c, _) = fixture::seed_agent_with_group(&pool, "census-spelled-caller").await;
    let canonical = submitted_claim(&pool, s, group, 0).await;
    let dup = claim_with_authored_edge(&pool, s, c, "supersede_claim", group, 0).await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::ClaimRepository::mark_duplicate_act_conn(
            &mut conn,
            epigraph_core::ClaimId::from_uuid(dup),
            epigraph_core::ClaimId::from_uuid(canonical),
        )
        .await
        .expect("the dedup's act");
    }
    let supersedes: Option<Uuid> =
        sqlx::query_scalar("SELECT supersedes FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .expect("the duplicate");
    assert_eq!(supersedes, Some(canonical), "CALIBRATION: marked");

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        !dry.stdout.contains(&c.to_string()),
        "a tool spelling is not the act's marker: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        dry.show()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// link-legacy-authors
// ─────────────────────────────────────────────────────────────────────────────

/// Every shape the legacy tie must link or skip, around one human operator.
#[allow(dead_code)]
struct Legacy {
    human: Uuid,
    human_group: Uuid,
    old_author: Uuid,
    recent_author: Uuid,
    evidence_signer: Uuid,
    oauth_principal: Uuid,
    already_linked: Uuid,
    other_human: Uuid,
    excluded: Uuid,
    shared_signer: Uuid,
    writer_in_group: Uuid,
    no_rows: Uuid,
}

async fn legacy_fixture(pool: &PgPool) -> Legacy {
    let (human, human_group) = fixture::seed_agent_with_group(pool, "human").await;
    make_human(pool, human).await;
    let mut authors = Vec::new();
    for label in [
        "old", "recent", "signer", "oauth", "linked", "human2", "excluded", "shared", "writer",
        "none",
    ] {
        authors.push(fixture::seed_agent_with_group(pool, label).await);
    }
    let [old, recent, signer, oauth, linked, human2, excluded, shared, writer, none]: [(Uuid, Uuid);
        10] = authors.try_into().expect("ten");

    // Claims (unarmed, so every author may still write), all but one OLD.
    for (a, g) in [old, recent, oauth, linked, human2, excluded, shared, writer] {
        insert_claim(pool, a, g).await.expect("seed claim");
    }
    sqlx::query("UPDATE claims SET created_at = now() - interval '90 days' WHERE agent_id <> $1")
        .bind(recent.0)
        .execute(pool)
        .await
        .expect("age the claims");
    // An author through `evidence.signer_id` only.
    let c = insert_claim(pool, old.0, old.1).await.expect("claim");
    sqlx::query("UPDATE claims SET created_at = now() - interval '90 days' WHERE id = $1")
        .bind(c)
        .execute(pool)
        .await
        .expect("age");
    let ev = fixture::seed_evidence(pool, c, "testimony").await;
    sqlx::query("UPDATE evidence SET signer_id = $2, signature = $3 WHERE id = $1")
        .bind(ev)
        .bind(signer.0)
        .bind(vec![7u8; 64])
        .execute(pool)
        .await
        .expect("signer");
    // An HTTP service principal.
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'legacy service', 'service', ARRAY['claims:write'], 'active', $2, \
                 'Example', 'ops@example.invalid')",
    )
    .bind(format!("service-{}", oauth.0))
    .bind(oauth.0)
    .execute(pool)
    .await
    .expect("service client");
    // Already linked (live): not a candidate at all.
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, linked.0, human)
            .await
            .expect("live link");
    }
    make_human(pool, human2.0).await;
    // 107's shared-signer fingerprint: lineage to two principals.
    for target in [human, human2.0] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'agent', $2, 'agent', 'OPERATED_BY')",
        )
        .bind(shared.0)
        .bind(target)
        .execute(pool)
        .await
        .expect("lineage edge");
    }
    // A live writer row in the operator's group, with no link.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(human_group)
    .bind(writer.0)
    .execute(pool)
    .await
    .expect("writer row");

    Legacy {
        human,
        human_group,
        old_author: old.0,
        recent_author: recent.0,
        evidence_signer: signer.0,
        oauth_principal: oauth.0,
        already_linked: linked.0,
        other_human: human2.0,
        excluded: excluded.0,
        shared_signer: shared.0,
        writer_in_group: writer.0,
        no_rows: none.0,
    }
}

/// The legacy tie links exactly the quiet, non-principal, non-human authors
/// (through any author column) with RETIRED links and no membership, skips and
/// names every other shape, writes nothing on a dry run, audits each applied
/// run once, and is idempotent.
///
/// Verified to fail, each mutation of the definer applied alone:
/// * the `recent_writer` arm removed -> the recent author is linked;
/// * the `oauth_principal` arm removed -> the service principal is linked;
/// * the link inserted with `retired = false` -> the retired assertion fails.
#[sqlx::test(migrations = "../../migrations")]
async fn link_legacy_authors_ties_exactly_the_quiet_legacy_authors(pool: PgPool) {
    let fx = legacy_fixture(&pool).await;
    let excl = std::env::temp_dir().join(format!("legacy-exclude-{}", Uuid::new_v4()));
    std::fs::write(&excl, format!("# not this one\n{}\n", fx.excluded)).expect("exclude file");
    let human_s = fx.human.to_string();
    let excl_s = excl.display().to_string();
    let args = [
        "link-legacy-authors",
        "--operator",
        human_s.as_str(),
        "--exclude-agents-file",
        excl_s.as_str(),
    ];
    let links = || {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, bool)>(
                "SELECT agent_id, retired FROM operator_links ORDER BY agent_id",
            )
            .fetch_all(&pool)
            .await
            .expect("links")
        }
    };
    let audits = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM security_events \
                  WHERE event_type = 'operator.legacy_authors_linked'",
            )
            .fetch_one(&pool)
            .await
            .expect("audits")
        }
    };
    let before = links().await;

    let dry = run_op(&pool, &args).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    for (tag, agent) in [
        ("LINKED-RETIRED", fx.old_author),
        ("LINKED-RETIRED", fx.evidence_signer),
        ("SKIPPED:recent_writer", fx.recent_author),
        ("SKIPPED:oauth_principal", fx.oauth_principal),
        ("SKIPPED:human_operator", fx.other_human),
        ("SKIPPED:excluded", fx.excluded),
        ("SKIPPED:shared_signer", fx.shared_signer),
        ("SKIPPED:write_authority", fx.writer_in_group),
    ] {
        assert!(
            dry.stdout.contains(&format!("{tag}\t{agent}")),
            "expected {tag} for {agent}:\n{}",
            dry.show()
        );
    }
    // Not candidates: already linked, authored nothing, the operator itself.
    // (The operator's id is on the header line, so look for a per-agent line.)
    for absent in [fx.already_linked, fx.no_rows, fx.human] {
        assert!(
            !dry.stdout.contains(&format!("\t{absent}")),
            "{absent} is not a candidate:\n{}",
            dry.show()
        );
    }
    assert_eq!(links().await, before, "a dry run must link nothing");
    assert_eq!(
        audits().await,
        0,
        "a dry run's audit row rolls back with it"
    );

    let mut apply = args.to_vec();
    apply.push("--apply");
    let applied = run_op(&pool, &apply).await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    let mut expected = before.clone();
    expected.push((fx.old_author, true));
    expected.push((fx.evidence_signer, true));
    expected.sort();
    assert_eq!(
        links().await,
        expected,
        "exactly the two quiet legacy authors, RETIRED:\n{}",
        applied.show()
    );
    let memberships: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships WHERE group_id = $1 AND agent_id = ANY($2)",
    )
    .bind(fx.human_group)
    .bind(vec![fx.old_author, fx.evidence_signer])
    .fetch_one(&pool)
    .await
    .expect("memberships");
    assert_eq!(memberships, 0, "a retired tie grants no membership");
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'operator.legacy_authors_linked'",
    )
    .fetch_one(&pool)
    .await
    .expect("one audit row");
    assert_eq!(details["linked"], 2, "{details}");
    assert_eq!(details["candidates"], 8, "{details}");

    let again = run_op(&pool, &apply).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        !again.stdout.contains("LINKED-RETIRED"),
        "a re-run links nothing new:\n{}",
        again.show()
    );
    assert_eq!(links().await, expected);
    assert_eq!(audits().await, 2, "one audit row per applied run");
    let _ = std::fs::remove_file(excl);
}

/// The operator must be a HUMAN operator; nothing is tied otherwise.
#[sqlx::test(migrations = "../../migrations")]
async fn link_legacy_authors_refuses_a_non_human_operator(pool: PgPool) {
    let (not_human, _) = fixture::seed_agent_with_group(&pool, "not-human").await;
    let (author, group) = fixture::seed_agent_with_group(&pool, "author").await;
    insert_claim(&pool, author, group).await.expect("claim");
    let r = run_op(
        &pool,
        &[
            "link-legacy-authors",
            "--operator",
            &not_human.to_string(),
            "--no-quiet-window",
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("is not a human operator"), "{}", r.show());
    assert_eq!(link_row(&pool, author).await, None);
}

// ─────────────────────────────────────────────────────────────────────────────
// reown-linked
// ─────────────────────────────────────────────────────────────────────────────

async fn owner_of(pool: &PgPool, table: &str, id: Uuid) -> Uuid {
    sqlx::query_scalar(&format!("SELECT owner_group_id FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("owner")
}

/// `reown-linked` moves exactly the claims a LINKED author's own personal group
/// owns into the operator's group, and their derived rows follow through
/// migration 070's arm (d) trigger (the evidence row below is never written by
/// the command itself). An unlinked author's claim and a linked author's claim
/// in a THIRD group stay put; a dry run moves nothing; a re-run finds nothing.
///
/// Verified to fail: the candidate query's personal-group predicate negated
/// (`g.kind <> 'personal'`) -> the linked author's claim is not moved.
#[sqlx::test(migrations = "../../migrations")]
async fn reown_linked_moves_a_linked_authors_personal_claims_and_their_derived_rows(pool: PgPool) {
    let (human, human_group) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (linked, linked_group) = fixture::seed_agent_with_group(&pool, "linked").await;
    let (unlinked, unlinked_group) = fixture::seed_agent_with_group(&pool, "unlinked").await;
    let third = fixture::seed_group(&pool).await;

    let mine = insert_claim(&pool, linked, linked_group)
        .await
        .expect("claim");
    let evidence = fixture::seed_evidence(&pool, mine, "testimony").await;
    assert_eq!(owner_of(&pool, "evidence", evidence).await, linked_group);
    let in_third = insert_claim(&pool, linked, third).await.expect("claim");
    let theirs = insert_claim(&pool, unlinked, unlinked_group)
        .await
        .expect("claim");
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_retired_agent(&mut conn, linked, human)
            .await
            .expect("retired link");
    }
    let dir = std::env::temp_dir().join(format!("reown-linked-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("dir");
    let m1 = dir.join("m1.jsonl").display().to_string();
    let m2 = dir.join("m2.jsonl").display().to_string();
    let m3 = dir.join("m3.jsonl").display().to_string();
    let human_s = human.to_string();

    let dry = run_op(
        &pool,
        &[
            "reown-linked",
            "--operator",
            &human_s,
            "--legacy-owner",
            "operator",
            "--manifest-out",
            &m1,
        ],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("candidates=1"), "{}", dry.show());
    assert_eq!(
        owner_of(&pool, "claims", mine).await,
        linked_group,
        "dry run"
    );

    let applied = run_op(
        &pool,
        &[
            "reown-linked",
            "--operator",
            &human_s,
            "--legacy-owner",
            "operator",
            "--manifest-out",
            &m2,
            "--apply",
        ],
    )
    .await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert_eq!(
        owner_of(&pool, "claims", mine).await,
        human_group,
        "{}",
        applied.show()
    );
    assert_eq!(
        owner_of(&pool, "evidence", evidence).await,
        human_group,
        "the derived row follows its claim (070 arm (d))"
    );
    assert_eq!(owner_of(&pool, "claims", in_third).await, third);
    assert_eq!(owner_of(&pool, "claims", theirs).await, unlinked_group);

    let again = run_op(
        &pool,
        &[
            "reown-linked",
            "--operator",
            &human_s,
            "--legacy-owner",
            "operator",
            "--manifest-out",
            &m3,
            "--apply",
        ],
    )
    .await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(again.stdout.contains("candidates=0"), "{}", again.show());
    let _ = std::fs::remove_dir_all(dir);
}

/// Two humans (OB5): an agent is tied to ONE human for life. `link` to a second
/// human is refused (107's one-operator rule, surfaced by name), and the first
/// link is left exactly as it was, whether it is live or retired.
///
/// Verified to fail: 107's one-operator refusal in `epigraph_link_operator`
/// (`IF v_other IS NOT NULL`) disabled -> the live agent's `link` to the second
/// human no longer exits 1.
#[sqlx::test(migrations = "../../migrations")]
async fn link_refuses_a_second_human_live_or_retired(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "human-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "human-b").await;
    make_human(&pool, a).await;
    make_human(&pool, b).await;
    let (live, _) = fixture::seed_agent_with_group(&pool, "live").await;
    let (retired, _) = fixture::seed_agent_with_group(&pool, "retired").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, live, a)
            .await
            .expect("live -> a");
        epigraph_db::AgentRepository::link_retired_agent(&mut conn, retired, a)
            .await
            .expect("retired -> a");
    }
    for agent in [live, retired] {
        let r = run_op(
            &pool,
            &[
                "link",
                "--agent",
                &agent.to_string(),
                "--operator",
                &b.to_string(),
                "--apply",
            ],
        )
        .await;
        assert_eq!(r.code, 1, "{}", r.show());
        assert!(
            r.stderr.contains("already has a link to operator"),
            "{}",
            r.show()
        );
    }
    assert_eq!(link_row(&pool, live).await, Some((a, false)));
    assert_eq!(link_row(&pool, retired).await, Some((a, true)));
}

// ─────────────────────────────────────────────────────────────────────────────
// register-human-operator / revoke-human-operator
// ─────────────────────────────────────────────────────────────────────────────

/// The registry through the real binary: a dry run registers nothing; `--apply`
/// registers the agent of an active human client (audited once), after which a
/// link to it succeeds; an agent without a human client is refused; revoking
/// stops the human binding at once.
///
/// Delta review SEC-D6 / DIS-D7: the client is NAMED (`--client`, required).
/// An application session may insert an ACTIVE `human` client naming the
/// person before the operator registers it; the registration records the
/// client the operator named, not the planted one, and a registration for a
/// different client than the recorded one is refused.
///
/// Verified to fail: `human::register` committing its dry-run transaction ->
/// the "nothing registered" assertion fails; `human::register` binding NULL
/// for the client (the pre-fix "the agent's one active human client") -> the
/// definer refuses the two-client person and the registration fails.
#[sqlx::test(migrations = "../../migrations")]
async fn register_and_revoke_a_human_operator(pool: PgPool) {
    let (person, _) = fixture::seed_agent_with_group(&pool, "person").await;
    let client_row = |label: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO oauth_clients (client_id, client_name, client_type, \
                                            allowed_scopes, status, agent_id) \
                 VALUES ($1, $2, 'human', ARRAY['claims:write'], 'active', $3) RETURNING id",
            )
            .bind(format!("{label}-{person}"))
            .bind(label)
            .bind(person)
            .fetch_one(&pool)
            .await
            .expect("human client")
        }
    };
    let real_client = client_row("person").await;
    // Planted by an application session (the app role holds INSERT on
    // oauth_clients), before the operator registers the person.
    let planted = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                        status, agent_id) \
             VALUES ($1, 'planted', 'human', ARRAY['claims:write'], 'active', $2) RETURNING id",
        )
        .bind(format!("planted-{person}"))
        .bind(person)
        .fetch_one(&mut *conn)
        .await
        .expect("the app role inserts a human client");
        (conn, id)
    })
    .await;
    let c = real_client.to_string();
    let (service, _) = fixture::seed_agent_with_group(&pool, "not-a-person").await;
    let registered = |agent: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT public.epigraph_is_human_operator($1)")
                .bind(agent)
                .fetch_one(&pool)
                .await
                .expect("human read")
        }
    };
    let p = person.to_string();

    let unnamed = run_op(
        &pool,
        &[
            "register-human-operator",
            "--agent",
            &p,
            "--reason",
            "test",
            "--apply",
        ],
    )
    .await;
    assert_ne!(
        unnamed.code,
        0,
        "the client must be named: {}",
        unnamed.show()
    );
    assert!(!registered(person).await);

    let dry = run_op(
        &pool,
        &[
            "register-human-operator",
            "--agent",
            &p,
            "--client",
            &c,
            "--reason",
            "test",
        ],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("WOULD BE REGISTERED"), "{}", dry.show());
    assert!(!registered(person).await, "a dry run must register nothing");

    let applied = run_op(
        &pool,
        &[
            "register-human-operator",
            "--agent",
            &p,
            "--client",
            &c,
            "--reason",
            "test",
            "--apply",
        ],
    )
    .await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert!(registered(person).await);
    let recorded: Uuid =
        sqlx::query_scalar("SELECT client_id FROM human_operators WHERE agent_id = $1")
            .bind(person)
            .fetch_one(&pool)
            .await
            .expect("recorded client");
    assert_eq!(
        recorded, real_client,
        "the registration records the client the operator named, not the planted one"
    );
    let other = run_op(
        &pool,
        &[
            "register-human-operator",
            "--agent",
            &p,
            "--client",
            &planted.to_string(),
            "--reason",
            "test",
            "--apply",
        ],
    )
    .await;
    assert_eq!(
        other.code,
        1,
        "a registration for another client is refused: {}",
        other.show()
    );
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'operator.human_registered' \
            AND agent_id = $1",
    )
    .bind(person)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audits, 1);
    let (agent, _) = fixture::seed_agent_with_group(&pool, "its-agent").await;
    let linked = run_op(
        &pool,
        &[
            "link",
            "--agent",
            &agent.to_string(),
            "--operator",
            &p,
            "--apply",
        ],
    )
    .await;
    assert_eq!(linked.code, 0, "{}", linked.show());

    let refused = run_op(
        &pool,
        &[
            "register-human-operator",
            "--agent",
            &service.to_string(),
            "--client",
            &c,
            "--reason",
            "test",
            "--apply",
        ],
    )
    .await;
    assert_eq!(refused.code, 1, "{}", refused.show());
    assert!(!registered(service).await);

    let revoked = run_op(
        &pool,
        &[
            "revoke-human-operator",
            "--agent",
            &p,
            "--reason",
            "left",
            "--apply",
        ],
    )
    .await;
    assert_eq!(revoked.code, 0, "{}", revoked.show());
    assert!(revoked.stdout.contains("REVOKED"), "{}", revoked.show());
    assert!(
        !registered(person).await,
        "a revoked human is no longer one"
    );
}

/// `reown-linked --legacy-owner platform` moves only a LIVE-linked author's
/// personal-group claims, and reports (never moves) a retired-linked author's.
///
/// Verified to fail: the candidate query's `($2 OR NOT l.retired)` reduced to
/// `TRUE` -> the retired-linked author's claim moves too.
#[sqlx::test(migrations = "../../migrations")]
async fn reown_linked_under_platform_moves_only_live_linked_authors(pool: PgPool) {
    let (human, human_group) = fixture::seed_human_operator(&pool, "human").await;
    let (live, live_group) = fixture::seed_agent_with_group(&pool, "live").await;
    let (retired, retired_group) = fixture::seed_agent_with_group(&pool, "retired").await;
    let c_live = insert_claim(&pool, live, live_group).await.expect("claim");
    let c_retired = insert_claim(&pool, retired, retired_group)
        .await
        .expect("claim");
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, live, human)
            .await
            .expect("live link");
        epigraph_db::AgentRepository::link_retired_agent(&mut conn, retired, human)
            .await
            .expect("retired link");
    }
    let m = std::env::temp_dir().join(format!("reown-platform-{}.jsonl", Uuid::new_v4()));
    let m_s = m.display().to_string();
    let r = run_op(
        &pool,
        &[
            "reown-linked",
            "--operator",
            &human.to_string(),
            "--legacy-owner",
            "platform",
            "--manifest-out",
            &m_s,
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.stdout.contains("REPORT\t1 claim(s)"), "{}", r.show());
    assert_eq!(owner_of(&pool, "claims", c_live).await, human_group);
    assert_eq!(owner_of(&pool, "claims", c_retired).await, retired_group);
    let _ = std::fs::remove_file(m);
}

/// Review SEC-9: `link` lists every writer/admin row the agent already holds in
/// a group its new operator does not write (another human's group), keeps them
/// by default, and revokes them in the link's own transaction under
/// `--revoke-foreign-writes`. Never a refusal (any app session can enrol an
/// unlinked agent as a writer in its own group, so a refusal would strand it).
///
/// Verified to fail: the `UPDATE group_memberships ... revoked_at` statement in
/// `bind::run` removed -> the row in B's group stays live after `--apply`.
#[sqlx::test(migrations = "../../migrations")]
async fn link_lists_and_on_request_revokes_writer_rows_in_another_humans_group(pool: PgPool) {
    let (a, _) = fixture::seed_agent_with_group(&pool, "human-a").await;
    make_human(&pool, a).await;
    let (b, b_group) = fixture::seed_agent_with_group(&pool, "human-b").await;
    make_human(&pool, b).await;
    let (z, _) = fixture::seed_agent_with_group(&pool, "enrolled-by-b").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(b_group)
    .bind(z)
    .execute(&pool)
    .await
    .expect("B enrolled Z before any link");
    let live_in_b = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM group_memberships WHERE group_id = $1 \
                   AND agent_id = $2 AND revoked_at IS NULL)",
            )
            .bind(b_group)
            .bind(z)
            .fetch_one(&pool)
            .await
            .expect("membership")
        }
    };
    let (z_s, a_s, g_s) = (z.to_string(), a.to_string(), b_group.to_string());

    let dry = run_op(&pool, &["link", "--agent", &z_s, "--operator", &a_s]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .lines()
            .any(|l| l.starts_with("FOREIGN-WRITE") && l.contains(&g_s) && l.contains("KEPT")),
        "{}",
        dry.show()
    );

    let applied = run_op(
        &pool,
        &[
            "link",
            "--agent",
            &z_s,
            "--operator",
            &a_s,
            "--revoke-foreign-writes",
            "--apply",
        ],
    )
    .await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert!(
        applied
            .stdout
            .lines()
            .any(|l| l.starts_with("FOREIGN-WRITE") && l.contains(&g_s) && l.contains("REVOKED")),
        "{}",
        applied.show()
    );
    assert!(!live_in_b().await, "the row in B's group is revoked");
    assert_eq!(link_row(&pool, z).await, Some((a, false)));
}

/// A keyed team group with `agent` as `role`; the group's id.
async fn keyed_team(pool: &PgPool, label: &str, agent: Uuid, role: &str) -> Uuid {
    let g: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:group:' || gen_random_uuid()::text, ''::bytea, 'team', $2) \
         RETURNING id",
    )
    .bind(label)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("team");
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')")
        .bind(g)
        .execute(pool)
        .await
        .expect("key epoch");
    member(pool, g, agent, role).await;
    g
}

async fn member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("membership");
}

/// `(the group is marked for a re-seal, its key epoch's status)`.
async fn rekey_state(pool: &PgPool, group: Uuid) -> (bool, String) {
    sqlx::query_as(
        "SELECT g.reseal_required_at IS NOT NULL, e.status::text \
           FROM groups g JOIN group_key_epochs e ON e.group_id = g.id WHERE g.id = $1",
    )
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("re-key state")
}

/// The details of every audit row a foreign-write revoke wrote.
async fn foreign_revoke_audits(pool: &PgPool) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'operator.foreign_writes_revoked' ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

/// `--revoke-foreign-writes`, on both verbs that take it, removes a member the
/// way every other member removal does: the only admin of a group is KEPT and
/// reported so, a revoked member's group is marked for a re-key, each line
/// names the role, and one audit row records the act. A dry run prints the
/// same groups and writes none of it.
#[sqlx::test(migrations = "../../migrations")]
async fn revoking_foreign_writes_keeps_a_groups_last_admin_and_marks_the_rest(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (peer, _) = fixture::seed_agent_with_group(&pool, "peer").await;
    // These groups are in the team verbs' namespace, where only a registered
    // human is a live admin (migration 164): the peer has to be one to count
    // as the other admin.
    make_human(&pool, peer).await;
    let human_s = human.to_string();
    for verb in ["link", "allow-author-binding-client"] {
        let (agent, _) = fixture::seed_agent_with_group(&pool, verb).await;
        let sole = keyed_team(&pool, "sole admin", agent, "admin").await;
        let shared = keyed_team(&pool, "two admins", agent, "admin").await;
        member(&pool, shared, peer, "admin").await;
        let written = keyed_team(&pool, "writer only", peer, "admin").await;
        member(&pool, written, agent, "writer").await;

        let named = if verb == "link" {
            agent.to_string()
        } else {
            client_for(&pool, agent, "service").await.to_string()
        };
        let mut args = vec![verb, "--operator", &human_s, "--revoke-foreign-writes"];
        if verb == "link" {
            args.extend(["--agent", &named]);
        } else {
            args.extend(["--client", &named, "--reason", "writes for this human"]);
        }
        let audits_before = foreign_revoke_audits(&pool).await.len();
        let line = |r: &Run, group: Uuid| -> String {
            r.stdout
                .lines()
                .find(|l| l.starts_with("FOREIGN-WRITE") && l.contains(&group.to_string()))
                .unwrap_or_else(|| panic!("{verb}: no line for {group}: {}", r.show()))
                .to_string()
        };

        let dry = run_op(&pool, &args).await;
        assert_eq!(dry.code, 0, "{verb}: {}", dry.show());
        for (group, role, state) in [
            (sole, "role=admin", "KEPT (the group's last admin"),
            (shared, "role=admin", "WOULD BE REVOKED"),
            (written, "role=writer", "WOULD BE REVOKED"),
        ] {
            let l = line(&dry, group);
            assert!(l.contains(role) && l.contains(state), "{verb}: {l}");
            assert_eq!(live_writer_rows(&pool, group, agent).await, 1, "{verb}");
            assert_eq!(
                rekey_state(&pool, group).await,
                (false, "active".to_string()),
                "{verb}: a dry run marks nothing"
            );
        }
        assert_eq!(foreign_revoke_audits(&pool).await.len(), audits_before);

        args.push("--apply");
        let applied = run_op(&pool, &args).await;
        assert_eq!(applied.code, 0, "{verb}: {}", applied.show());
        let l = line(&applied, sole);
        assert!(l.contains("KEPT (the group's last admin"), "{verb}: {l}");
        assert_eq!(
            live_writer_rows(&pool, sole, agent).await,
            1,
            "{verb}: the last admin stays"
        );
        assert_eq!(
            rekey_state(&pool, sole).await,
            (false, "active".to_string()),
            "{verb}: nobody left, nothing to re-key"
        );
        for group in [shared, written] {
            let l = line(&applied, group);
            assert!(
                l.contains(": REVOKED") && !l.contains("WOULD BE"),
                "{verb}: {l}"
            );
            assert_eq!(live_writer_rows(&pool, group, agent).await, 0, "{verb}");
            assert_eq!(
                rekey_state(&pool, group).await,
                (true, "rotating".to_string()),
                "{verb}: the group needs a re-key"
            );
        }
        let audits = foreign_revoke_audits(&pool).await;
        assert_eq!(audits.len(), audits_before + 1, "{verb}: one audit row");
        let text = audits.last().expect("just counted").to_string();
        for id in [agent, human, sole, shared, written] {
            assert!(text.contains(&id.to_string()), "{verb}: {id} in {text}");
        }
    }
}

/// A kept last admin says what can be done about it. In a team that is making
/// another member an admin; in a personal group no command does that, so the
/// line says the row stays instead of asking for it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_kept_last_admin_is_advised_only_what_its_group_allows(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (owner, personal) = fixture::seed_agent_with_group(&pool, "owner").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "agent").await;
    let team = keyed_team(&pool, "team", agent, "admin").await;
    member(&pool, personal, agent, "admin").await;
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(personal)
    .bind(owner)
    .execute(&pool)
    .await
    .expect("end the owner's row");

    let run = run_op(
        &pool,
        &[
            "link",
            "--agent",
            &agent.to_string(),
            "--operator",
            &human.to_string(),
            "--revoke-foreign-writes",
            "--apply",
        ],
    )
    .await;
    assert_eq!(run.code, 0, "{}", run.show());
    let line = |group: Uuid| {
        run.stdout
            .lines()
            .find(|l| l.starts_with("FOREIGN-WRITE") && l.contains(&group.to_string()))
            .unwrap_or_else(|| panic!("no line for {group}: {}", run.show()))
    };
    let advice = "make another member an admin first";
    assert!(line(team).contains(advice), "{}", line(team));
    let kept = line(personal);
    assert!(
        kept.contains("KEPT (the group's last admin") && !kept.contains(advice),
        "{kept}"
    );
    assert!(
        kept.contains("personal group") && kept.contains("the row stays"),
        "{kept}"
    );
    assert_eq!(live_writer_rows(&pool, personal, agent).await, 1);
}

/// Review C5: an LLM identity whose process created its own agent row on an
/// app DSN (where it could not record its LLM provenance) gets the provenance
/// when the host links it by `--agent-model` / `--agent-system-prompt-hash`,
/// the form the process's refusal now prints.
///
/// Verified to fail: `set_llm_properties` back under `if agent_created` ->
/// the pre-existing row's properties stay `{}`.
#[sqlx::test(migrations = "../../migrations")]
async fn link_records_the_llm_provenance_of_a_row_the_process_created(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let model = "provenance-model";
    let hash = "cd".repeat(32);
    let key = epigraph_crypto::keypair_from_llm_agent_prehashed(model, &hash).public_key();
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, 'mcp-agent') RETURNING id",
    )
    .bind(key.to_vec())
    .fetch_one(&pool)
    .await
    .expect("the row the process created");
    let human_s = human.to_string();
    let r = run_op(
        &pool,
        &[
            "link",
            "--agent-model",
            model,
            "--agent-system-prompt-hash",
            hash.as_str(),
            "--operator",
            human_s.as_str(),
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let (m, src): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT properties->>'llm_model', properties->>'source' FROM agents WHERE id = $1",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("agent");
    assert_eq!(m.as_deref(), Some(model));
    assert_eq!(src.as_deref(), Some("mcp-llm-agent"));
    assert_eq!(link_row(&pool, agent).await, Some((human, false)));
}

// ─────────────────────────────────────────────────────────────────────────────
// register-system-agent (migration 148) and the arm census's system roles
// ─────────────────────────────────────────────────────────────────────────────

const SYSTEM_EVENT: &str = "operator.system_agent_registered";

async fn registry_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM system_agents")
        .fetch_one(pool)
        .await
        .expect("registry rows")
}

async fn system_audit_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(SYSTEM_EVENT)
        .fetch_one(pool)
        .await
        .expect("audit rows")
}

/// An agent holding the workflow-ingest role's LEGACY key, as every database
/// created before migration 148 has one.
async fn legacy_key_holder(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, 'workflow-ingest-system') \
         RETURNING id",
    )
    .bind(
        epigraph_db::SystemAgentRole::WorkflowIngest
            .legacy_public_key()
            .as_slice(),
    )
    .fetch_one(pool)
    .await
    .expect("legacy key holder")
}

fn register_args<'a>(agent: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec![
        "register-system-agent",
        "--role",
        "workflow-ingest",
        "--agent",
        agent,
        "--reason",
        "the ingest identity",
    ];
    v.extend_from_slice(extra);
    v
}

/// The dry run runs the definer and rolls it back (no row, no audit row);
/// `--apply` records exactly one row and one audit row; a repeat is
/// ALREADY-REGISTERED with no second audit row. The identity line comes first.
///
/// Kills: the dry run committing (its "nothing written" assertions would fail).
#[sqlx::test(migrations = "../../migrations")]
async fn register_system_agent_dry_run_changes_nothing_and_apply_records_once(pool: PgPool) {
    let s = legacy_key_holder(&pool).await;
    let s_str = s.to_string();

    let dry = run_op(&pool, &register_args(&s_str, &[])).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains(&format!(
            "AGENT\tid={s_str}\tdisplay_name=workflow-ingest-system"
        )),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("link=none\tkey=LEGACY"),
        "{}",
        dry.show()
    );
    assert!(!dry.stdout.contains("WARNING"), "{}", dry.show());
    assert!(
        dry.stdout.contains(&format!(
            "WOULD BE REGISTERED\trole=workflow-ingest\tagent={s_str}"
        )),
        "{}",
        dry.show()
    );
    assert_eq!(registry_rows(&pool).await, 0, "a dry run registers nothing");
    assert_eq!(
        system_audit_rows(&pool).await,
        0,
        "a dry run audits nothing"
    );

    let apply = run_op(&pool, &register_args(&s_str, &["--apply"])).await;
    assert_eq!(apply.code, 0, "{}", apply.show());
    assert!(
        apply.stdout.contains(&format!(
            "\nREGISTERED\trole=workflow-ingest\tagent={s_str}"
        )),
        "{}",
        apply.show()
    );
    assert_eq!(registry_rows(&pool).await, 1);
    assert_eq!(system_audit_rows(&pool).await, 1);

    let again = run_op(&pool, &register_args(&s_str, &["--apply"])).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again.stdout.contains("ALREADY-REGISTERED"),
        "{}",
        again.show()
    );
    assert_eq!(system_audit_rows(&pool).await, 1, "no second audit row");
}

/// Migration 439's operator deploy step, end to end: `register-system-agent
/// --role mcp-server` registers the HTTP MCP server's own agent. That agent
/// never held the role's legacy key (it signs with its own), so `--apply`
/// without `--key-not-legacy-ok` is refused and registers nothing; with it,
/// exactly one 'mcp-server' row and one audit row are written.
///
/// Kills: `mcp-server` dropped from the CLI's role vocabulary (refused as an
/// unknown role) and the legacy-key guard skipped for the new role (the
/// first `--apply` would register).
#[sqlx::test(migrations = "../../migrations")]
async fn register_system_agent_registers_the_mcp_server_agent(pool: PgPool) {
    let s: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) \
         VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), 'mcp-server-agent') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("the server's own agent");
    let s_str = s.to_string();
    let args = |extra: &[&'static str]| {
        let mut v: Vec<String> = [
            "register-system-agent",
            "--role",
            "mcp-server",
            "--agent",
            s_str.as_str(),
            "--reason",
            "the HTTP MCP server's own agent",
        ]
        .iter()
        .map(|a| (*a).to_string())
        .collect();
        v.extend(extra.iter().map(|a| (*a).to_string()));
        v
    };
    let run = |argv: Vec<String>| {
        let pool = pool.clone();
        async move {
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            run_op(&pool, &argv).await
        }
    };

    let refused = run(args(&["--apply"])).await;
    assert_ne!(refused.code, 0, "{}", refused.show());
    assert!(
        refused
            .stderr
            .contains("its current key is NOT the role's legacy key"),
        "{}",
        refused.show()
    );
    assert_eq!(registry_rows(&pool).await, 0, "nothing registered");
    assert_eq!(system_audit_rows(&pool).await, 0, "nothing audited");

    let apply = run(args(&["--key-not-legacy-ok", "--apply"])).await;
    assert_eq!(apply.code, 0, "{}", apply.show());
    assert!(
        apply
            .stdout
            .contains(&format!("\nREGISTERED\trole=mcp-server\tagent={s_str}")),
        "{}",
        apply.show()
    );
    let role: String = sqlx::query_scalar("SELECT role FROM system_agents WHERE agent_id = $1")
        .bind(s)
        .fetch_one(&pool)
        .await
        .expect("the registration");
    assert_eq!(role, "mcp-server");
    assert_eq!(registry_rows(&pool).await, 1);
    assert_eq!(system_audit_rows(&pool).await, 1);
}

/// `--create-agent` stores the agent it makes as software (backlog 9d4673a0),
/// not as the `human` the column defaults to.
#[sqlx::test(migrations = "../../migrations")]
async fn register_system_agent_creates_a_software_agent(pool: PgPool) {
    let r = run_op(
        &pool,
        &[
            "register-system-agent",
            "--role",
            "legacy-ingest",
            "--create-agent",
            "--reason",
            "x",
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT a.agent_type::text FROM agents a JOIN system_agents s ON s.agent_id = a.id \
          WHERE s.role = 'legacy-ingest'",
    )
    .fetch_all(&pool)
    .await
    .expect("the created agent");
    assert_eq!(kinds, ["software_agent"]);
}

/// A typo in `--role` is refused by the tool, BEFORE any connection, naming
/// the valid roles. Kills: the client-side vocabulary check removed (the
/// table's CHECK would then answer 23514 after connecting, also writing
/// nothing, which is why the text and the missing "connected as" line are
/// asserted).
#[sqlx::test(migrations = "../../migrations")]
async fn register_system_agent_refuses_an_unknown_role_before_the_database(pool: PgPool) {
    let s = legacy_key_holder(&pool).await.to_string();
    let r = run_op(
        &pool,
        &[
            "register-system-agent",
            "--role",
            "workflow_ingest",
            "--agent",
            &s,
            "--reason",
            "x",
            "--apply",
        ],
    )
    .await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        r.stderr
            .contains("unknown system-agent role 'workflow_ingest'")
            && r.stderr.contains("valid: workflow-ingest"),
        "{}",
        r.show()
    );
    assert!(
        !r.stderr.contains("23514")
            && !r.stderr.contains("system_agents_role_known")
            && !r.stderr.contains("connected as"),
        "refused before the database: {}",
        r.show()
    );
    assert_eq!(registry_rows(&pool).await, 0);
    assert_eq!(system_audit_rows(&pool).await, 0);
}

/// On a DSN that is not a maintenance login the command is refused and
/// registers nothing. This is a regression test of the connect path
/// (`operator::connect()`'s maintenance-membership refusal answers before any
/// `register-system-agent` code runs); the definer's own refusal of an
/// application-role caller is
/// `register_on_an_app_role_connection_is_refused_by_the_definer`.
#[sqlx::test(migrations = "../../migrations")]
async fn register_system_agent_on_an_app_dsn_is_refused(pool: PgPool) {
    let s = legacy_key_holder(&pool).await.to_string();
    let role = format!("sysagent_probe_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE ROLE {role} LOGIN PASSWORD 'probe-only'"))
        .execute(&pool)
        .await
        .expect("probe login");
    sqlx::query(&format!("GRANT epigraph_app TO {role}"))
        .execute(&pool)
        .await
        .expect("an application login");
    let url = fixture::database_url_for(&pool).await;
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials in DATABASE_URL");
    let app_url = format!("{scheme}://{role}:probe-only@{host}");
    let out = Command::new(BIN)
        .args(register_args(&s, &["--apply"]))
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, app_url)
        .output()
        .expect("spawn epigraph-operator");
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let _ = sqlx::query(&format!("DROP OWNED BY {role}"))
        .execute(&pool)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE {role}"))
        .execute(&pool)
        .await;
    assert_ne!(code, 0, "{stderr}");
    assert!(stderr.contains("epigraph_maintenance"), "{stderr}");
    assert_eq!(registry_rows(&pool).await, 0);
    assert_eq!(system_audit_rows(&pool).await, 0);
}

/// The identity line before an immutable registration: a retired-linked agent
/// shows `link=retired:` and the definer then refuses it; an agent whose key
/// is not the legacy one shows `key=NOT-LEGACY` with a WARNING, and `--apply`
/// REFUSES it (nothing called, nothing written) unless `--key-not-legacy-ok`.
///
/// Kills: the identity line missing or computed from the wrong key; the
/// `--apply` refusal of a non-legacy key removed (the plain `--apply` lands).
#[sqlx::test(migrations = "../../migrations")]
async fn register_system_agent_prints_the_identity_line(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (retired, _) = fixture::seed_agent_with_group(&pool, "retired").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_retired_agent(&mut conn, retired, human)
            .await
            .expect("retired link");
    }
    let retired_s = retired.to_string();
    let r = run_op(&pool, &register_args(&retired_s, &[])).await;
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains(&format!("link=retired:{human}")),
        "{}",
        r.show()
    );
    assert!(r.stderr.contains("retired operator link"), "{}", r.show());

    let (fresh, _) = fixture::seed_agent_with_group(&pool, "secret-key").await;
    let fresh_s = fresh.to_string();
    let dry = run_op(&pool, &register_args(&fresh_s, &[])).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("key=NOT-LEGACY"), "{}", dry.show());
    assert!(dry.stdout.contains("\nWARNING\t"), "{}", dry.show());

    let refused = run_op(&pool, &register_args(&fresh_s, &["--apply"])).await;
    assert_ne!(refused.code, 0, "{}", refused.show());
    assert!(
        refused.stderr.contains("--key-not-legacy-ok"),
        "{}",
        refused.show()
    );
    assert_eq!(registry_rows(&pool).await, 0);
    assert_eq!(system_audit_rows(&pool).await, 0);

    let forced = run_op(
        &pool,
        &register_args(&fresh_s, &["--apply", "--key-not-legacy-ok"]),
    )
    .await;
    assert_eq!(forced.code, 0, "{}", forced.show());
    assert!(
        forced.stdout.contains("\nREGISTERED\t"),
        "{}",
        forced.show()
    );
    assert_eq!(registry_rows(&pool).await, 1);
}

/// The arm census names a system role with no registration, and stops naming
/// it once registered. Report only: the dry run arms nothing either way.
/// Kills: the `NOT EXISTS` inverted, or the line never printed.
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_names_an_unregistered_system_role(pool: PgPool) {
    let r = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains("SYSTEM-AGENT-UNREGISTERED\tworkflow-ingest\t"),
        "{}",
        r.show()
    );
    let s = legacy_key_holder(&pool).await;
    assert!(fixture::register_system_agent(&pool, s).await);
    let r = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        !r.stdout.contains("SYSTEM-AGENT-UNREGISTERED"),
        "{}",
        r.show()
    );
    assert!(!armed(&pool).await);
}

/// A >=148 tool against a database without the registry (a rehearsal database
/// below 148) still runs the census and says so, instead of failing on 42P01.
/// Kills: an unguarded registry read.
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_tolerates_a_database_without_the_registry(pool: PgPool) {
    sqlx::query("DROP TABLE public.system_agents")
        .execute(&pool)
        .await
        .expect("stand in for a database below 148");
    let r = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("SYSTEM-AGENT-REGISTRY-ABSENT"),
        "{}",
        r.show()
    );
}

/// `link-legacy-authors` never asks the definer to retire a REGISTERED system
/// agent: it adds every `system_agents` agent to the exclusion list, names
/// each one, and the tie runs for the other authors (migration 148 refuses a
/// retired link of a registered system agent, which would otherwise abort the
/// whole tie). Kills: the CLI exclusion missing (the run fails on the
/// `operator_links` refusal and ties no one).
#[sqlx::test(migrations = "../../migrations")]
async fn link_legacy_authors_excludes_a_registered_system_agent(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (s, s_group) = fixture::seed_agent_with_group(&pool, "system").await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "author").await;
    for (a, g) in [(s, s_group), (author, author_group)] {
        insert_claim(&pool, a, g).await.expect("seed claim");
    }
    assert!(fixture::register_system_agent(&pool, s).await);
    let human_s = human.to_string();
    let r = run_op(
        &pool,
        &[
            "link-legacy-authors",
            "--operator",
            &human_s,
            "--no-quiet-window",
            "--apply",
        ],
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains(&format!("AUTO-EXCLUDED\t{s}\tregistered system agent")),
        "{}",
        r.show()
    );
    assert!(
        r.stdout.contains(&format!("SKIPPED:excluded\t{s}")),
        "{}",
        r.show()
    );
    assert!(
        r.stdout.contains(&format!("LINKED-RETIRED\t{author}")),
        "{}",
        r.show()
    );
    assert_eq!(link_row(&pool, s).await, None, "S keeps its one link slot");
    assert_eq!(link_row(&pool, author).await, Some((human, true)));
}

/// The `--apply` refusal of a non-legacy key holds at the moment the definer
/// snapshots the key, not only at the identity line: an identity read before a
/// concurrent rotation (here: a stale `key_is_legacy = true` for an agent whose
/// key is not the legacy one) is refused inside the transaction and rolled
/// back. Kills: the in-transaction re-check removed (the stale identity
/// registers the rotated key).
#[sqlx::test(migrations = "../../migrations")]
async fn register_refuses_a_key_that_stopped_being_legacy_after_the_identity_line(pool: PgPool) {
    use epigraph_cli::operator::system_agent::{register, AgentIdentity, Outcome};
    let (s, _) = fixture::seed_agent_with_group(&pool, "rotated-meanwhile").await;
    let stale = AgentIdentity {
        id: s,
        display_name: None,
        key_kind: "ed25519".to_string(),
        link: "none".to_string(),
        key_is_legacy: true,
    };
    let role = epigraph_db::SystemAgentRole::WorkflowIngest;
    let id = stale.clone();
    let refused = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = register(&mut conn, role, &id, "x", true, false).await;
        (conn, r)
    })
    .await;
    let e = refused.expect_err("the rotated key is refused at registration time");
    assert!(e.to_string().contains("--key-not-legacy-ok"), "{e:#}");
    assert_eq!(registry_rows(&pool).await, 0, "rolled back");
    assert_eq!(system_audit_rows(&pool).await, 0, "its audit row with it");

    let id = stale.clone();
    let forced = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = register(&mut conn, role, &id, "x", true, true).await;
        (conn, r)
    })
    .await;
    assert_eq!(
        forced.expect("control: --key-not-legacy-ok registers it"),
        Outcome::Registered
    );
    assert_eq!(registry_rows(&pool).await, 1);
}

/// `register` on an APPLICATION-role connection reaches the definer and is
/// refused by its grant set (PostgreSQL's own text), registering nothing; the
/// CLI surfaces that refusal rather than swallowing it. Kills: the error of
/// the definer call dropped, or `register` committing anyway.
#[sqlx::test(migrations = "../../migrations")]
async fn register_on_an_app_role_connection_is_refused_by_the_definer(pool: PgPool) {
    use epigraph_cli::operator::system_agent::{register, AgentIdentity};
    let s = legacy_key_holder(&pool).await;
    let identity = AgentIdentity {
        id: s,
        display_name: None,
        key_kind: "ed25519".to_string(),
        link: "none".to_string(),
        key_is_legacy: true,
    };
    let role = epigraph_db::SystemAgentRole::WorkflowIngest;
    let r = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let r = register(&mut conn, role, &identity, "x", true, false).await;
        (conn, r)
    })
    .await;
    let e = r.expect_err("the application role cannot register");
    assert!(
        format!("{e:#}").contains("permission denied for function epigraph_register_system_agent"),
        "{e:#}"
    );
    assert_eq!(registry_rows(&pool).await, 0);
    assert_eq!(system_audit_rows(&pool).await, 0);
}

// ─────────────────────────────────────────────────────────────────────────────
// allow-author-binding-client / revoke-author-binding-client (migration 149)
// ─────────────────────────────────────────────────────────────────────────────

/// An OAuth client of `client_type` for `agent`, ACTIVE; returns its
/// `oauth_clients.id`. A service client carries the legal fields its CHECK
/// requires; an agent client is owned by a fresh human client.
async fn client_for(pool: &PgPool, agent: Uuid, client_type: &str) -> Uuid {
    let owner: Option<Uuid> = if client_type == "agent" {
        Some(
            sqlx::query_scalar(
                "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                            status) \
                 VALUES ($1, 'owner', 'human', ARRAY['claims:read'], 'active') RETURNING id",
            )
            .bind(format!("owner-{}", Uuid::new_v4()))
            .fetch_one(pool)
            .await
            .expect("owner client"),
        )
    } else {
        None
    };
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, status, \
                                    agent_id, owner_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'allowlist cli client', $2, ARRAY['claims:write'], 'active', $3, $4, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("allowlist-cli-{}", Uuid::new_v4()))
    .bind(client_type)
    .bind(agent)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("client")
}

/// `(live rows, allowed events)` for `client`.
async fn allowance_state(pool: &PgPool, client: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM author_binding_clients \
                  WHERE client_id = $1 AND revoked_at IS NULL), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type = 'platform.author_binding_client_allowed' \
                    AND details->>'client_id' = $1::text)",
    )
    .bind(client)
    .fetch_one(pool)
    .await
    .expect("allowance state")
}

/// Live (unrevoked) membership rows `agent` holds in `group`.
async fn live_writer_rows(pool: &PgPool, group: Uuid, agent: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("live membership rows")
}

/// The allow command: a dry run writes nothing; `--apply` records one row and
/// one audit event and prints the client, the pinned agent, the operator and
/// the binding the agent now has; the writer rows the agent holds in groups
/// its operator does not write are listed, and revoked on request in the same
/// transaction; a re-run on a dead allowance (client suspended) says
/// ALLOWED-BUT-INEFFECTIVE and exits non-zero; an agent-type client is warned
/// about its private key; a human-type client is refused with nothing
/// written; the revoke is a dry run first, then final.
///
/// Verified to fail: the effective-binding check removed from the binary (the
/// suspended re-run exits 0). Should fail if the dry run committed (rows after
/// the dry run).
#[sqlx::test(migrations = "../../migrations")]
async fn allow_and_revoke_an_author_binding_client(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "other-human").await;
    make_human(&pool, other).await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "service").await;
    let client = client_for(&pool, s, "service").await;
    // S holds a writer row in another human's group.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(other_group)
    .bind(s)
    .execute(&pool)
    .await
    .expect("foreign writer row");
    let (client_s, human_s) = (client.to_string(), human.to_string());
    let args = [
        "allow-author-binding-client",
        "--client",
        client_s.as_str(),
        "--operator",
        human_s.as_str(),
        "--reason",
        "the host writes for this human",
    ];

    let dry = run_op(&pool, &args).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("WOULD BE ALLOWED\t"), "{}", dry.show());
    assert!(
        dry.stdout.contains(&format!("group={other_group}")),
        "the foreign writer row is listed: {}",
        dry.show()
    );
    assert_eq!(
        allowance_state(&pool, client).await,
        (0, 0),
        "a dry run writes nothing"
    );

    let mut apply = args.to_vec();
    apply.push("--apply");
    let applied = run_op(&pool, &apply).await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    for fragment in [
        "ALLOWED\t".to_string(),
        format!("client={client}"),
        "type=service".to_string(),
        format!("agent={s}"),
        format!("operator={human}"),
        "binding=client_allowlist".to_string(),
        format!("FOREIGN-WRITE\tagent={s}\tgroup={other_group}"),
    ] {
        assert!(
            applied.stdout.contains(&fragment),
            "{fragment}: {}",
            applied.show()
        );
    }
    assert!(!applied.stdout.contains("WOULD BE"), "{}", applied.show());
    assert!(
        !applied.stdout.contains("WARNING"),
        "a service client: {}",
        applied.show()
    );
    assert_eq!(allowance_state(&pool, client).await, (1, 1));
    // Without the flag the foreign writer row is listed and KEPT: revoking
    // another human's group membership needs the operator's explicit consent.
    assert!(
        applied.stdout.contains(&format!(
            "FOREIGN-WRITE\tagent={s}\tgroup={other_group}\ta writer/admin row in a group its \
             operator does not write: KEPT"
        )),
        "{}",
        applied.show()
    );
    assert_eq!(
        live_writer_rows(&pool, other_group, s).await,
        1,
        "a plain --apply revokes no foreign writer row: {}",
        applied.show()
    );

    // A dry run WITH the flag says what it would revoke, and revokes nothing.
    let mut dry_revoke_foreign = args.to_vec();
    dry_revoke_foreign.push("--revoke-foreign-writes");
    let drf = run_op(&pool, &dry_revoke_foreign).await;
    assert_eq!(drf.code, 0, "{}", drf.show());
    assert!(
        drf.stdout.contains(&format!("group={other_group}"))
            && drf.stdout.contains("WOULD BE REVOKED"),
        "{}",
        drf.show()
    );
    assert_eq!(
        live_writer_rows(&pool, other_group, s).await,
        1,
        "a dry run revokes nothing: {}",
        drf.show()
    );

    // On request, the foreign writer row is revoked (same transaction).
    let mut revoke_foreign = apply.clone();
    revoke_foreign.push("--revoke-foreign-writes");
    let rf = run_op(&pool, &revoke_foreign).await;
    assert_eq!(rf.code, 0, "{}", rf.show());
    assert!(rf.stdout.contains("ALREADY-ALLOWED\t"), "{}", rf.show());
    assert!(
        rf.stdout.contains(&format!(
            "group={other_group}\ta writer/admin row in a group its operator does not write: \
             REVOKED"
        )),
        "{}",
        rf.show()
    );
    assert_eq!(
        live_writer_rows(&pool, other_group, s).await,
        0,
        "{}",
        rf.show()
    );
    assert_eq!(
        allowance_state(&pool, client).await,
        (1, 1),
        "no second allowance"
    );

    // A dead allowance is not reported as fine.
    let (s2, _) = fixture::seed_agent_with_group(&pool, "service-2").await;
    let client2 = client_for(&pool, s2, "service").await;
    let client2_s = client2.to_string();
    let args2 = [
        "allow-author-binding-client",
        "--client",
        client2_s.as_str(),
        "--operator",
        human_s.as_str(),
        "--reason",
        "second",
        "--apply",
    ];
    assert_eq!(run_op(&pool, &args2).await.code, 0);
    sqlx::query("UPDATE oauth_clients SET status = 'suspended' WHERE id = $1")
        .bind(client2)
        .execute(&pool)
        .await
        .expect("suspend");
    let dead = run_op(&pool, &args2).await;
    assert_ne!(dead.code, 0, "{}", dead.show());
    assert!(
        dead.stdout.contains("ALLOWED-BUT-INEFFECTIVE\t") && dead.stdout.contains("binding=-"),
        "{}",
        dead.show()
    );
    assert_eq!(
        allowance_state(&pool, client2).await,
        (1, 1),
        "nothing new written"
    );

    // An agent-type client: the private-key warning.
    let (a, _) = fixture::seed_agent_with_group(&pool, "agent-typed").await;
    let agent_client = client_for(&pool, a, "agent").await;
    let agent_client_s = agent_client.to_string();
    let warned = run_op(
        &pool,
        &[
            "allow-author-binding-client",
            "--client",
            agent_client_s.as_str(),
            "--operator",
            human_s.as_str(),
            "--reason",
            "x",
        ],
    )
    .await;
    assert_eq!(warned.code, 0, "{}", warned.show());
    assert!(
        warned.stdout.contains("WARNING") && warned.stdout.contains("private key"),
        "{}",
        warned.show()
    );

    // A human-type client: refused, nothing written.
    let (h2, _) = fixture::seed_agent_with_group(&pool, "human-typed").await;
    let human_client = client_for(&pool, h2, "human").await;
    let human_client_s = human_client.to_string();
    let refused = run_op(
        &pool,
        &[
            "allow-author-binding-client",
            "--client",
            human_client_s.as_str(),
            "--operator",
            human_s.as_str(),
            "--reason",
            "x",
            "--apply",
        ],
    )
    .await;
    assert_ne!(refused.code, 0, "{}", refused.show());
    assert_eq!(allowance_state(&pool, human_client).await, (0, 0));

    // Revoke: dry run, then final.
    let revoke = [
        "revoke-author-binding-client",
        "--client",
        client_s.as_str(),
        "--reason",
        "incident",
    ];
    let dry_revoke = run_op(&pool, &revoke).await;
    assert_eq!(dry_revoke.code, 0, "{}", dry_revoke.show());
    assert!(
        dry_revoke.stdout.contains("WOULD BE REVOKED"),
        "{}",
        dry_revoke.show()
    );
    assert_eq!(
        allowance_state(&pool, client).await.0,
        1,
        "a dry revoke changes nothing"
    );
    let mut revoke_apply = revoke.to_vec();
    revoke_apply.push("--apply");
    let revoked = run_op(&pool, &revoke_apply).await;
    assert_eq!(revoked.code, 0, "{}", revoked.show());
    assert!(
        revoked.stdout.contains("REVOKED\t") && !revoked.stdout.contains("WOULD BE"),
        "{}",
        revoked.show()
    );
    assert_eq!(allowance_state(&pool, client).await.0, 0);
    let binding: Option<String> = sqlx::query_scalar("SELECT public.epigraph_author_binding($1)")
        .bind(s)
        .fetch_one(&pool)
        .await
        .expect("binding");
    assert_eq!(binding, None, "the revoke unbinds");
}

/// The revoke command never reports a no-op as done: a client with no
/// allowance row (a mistyped id) exits non-zero and says NOT-ALLOWED, dry run
/// or `--apply`, writing nothing; an already-revoked allowance says
/// ALREADY-REVOKED with when and by whom, exits 0 (the end state holds) and
/// writes no second audit row.
///
/// Verified to fail: the pre-fix binary (an unknown client exits 0 with
/// NOT-ALLOWED; an already-revoked one prints the same NOT-ALLOWED).
#[sqlx::test(migrations = "../../migrations")]
async fn revoking_an_unknown_or_revoked_client_is_not_reported_as_done(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "service").await;
    let client = client_for(&pool, s, "service").await;
    allow_direct(&pool, client, human).await;
    let revoked_events = |pool: PgPool, client: Uuid| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM security_events \
              WHERE event_type = 'platform.author_binding_client_revoked' \
                AND details->>'client_id' = $1::text",
        )
        .bind(client)
        .fetch_one(&pool)
        .await
        .expect("revoke events")
    };

    // A mistyped id: no row names it.
    let unknown = Uuid::new_v4().to_string();
    for apply in [false, true] {
        let mut argv = vec![
            "revoke-author-binding-client",
            "--client",
            unknown.as_str(),
            "--reason",
            "incident",
        ];
        if apply {
            argv.push("--apply");
        }
        let out = run_op(&pool, &argv).await;
        assert_ne!(out.code, 0, "apply={apply}: {}", out.show());
        assert!(
            out.stdout
                .contains(&format!("NOT-ALLOWED\tclient={unknown}"))
                && !out.stdout.contains("REVOKED"),
            "apply={apply}: {}",
            out.show()
        );
    }
    assert_eq!(
        allowance_state(&pool, client).await.0,
        1,
        "the real allowance is untouched"
    );

    // Revoked once, then again.
    let client_s = client.to_string();
    let revoke = [
        "revoke-author-binding-client",
        "--client",
        client_s.as_str(),
        "--reason",
        "incident",
        "--apply",
    ];
    let first = run_op(&pool, &revoke).await;
    assert_eq!(first.code, 0, "{}", first.show());
    assert!(
        first.stdout.contains(&format!("REVOKED\tclient={client}")),
        "{}",
        first.show()
    );
    assert_eq!(revoked_events(pool.clone(), client).await, 1);
    let again = run_op(&pool, &revoke).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again
            .stdout
            .contains(&format!("ALREADY-REVOKED\tclient={client}\trevoked_at="))
            && again.stdout.contains("\trevoked_by=")
            && !again.stdout.contains("NOT-ALLOWED"),
        "{}",
        again.show()
    );
    assert_eq!(
        revoked_events(pool.clone(), client).await,
        1,
        "no second revoke is recorded"
    );
}

/// Allow `client` for `operator` on the harness (superuser) pool through the
/// maintenance definer.
async fn allow_direct(pool: &PgPool, client: Uuid, operator: Uuid) {
    sqlx::query("SELECT * FROM public.epigraph_allow_author_binding_client($1, $2, 'test')")
        .bind(client)
        .bind(operator)
        .execute(pool)
        .await
        .expect("allow");
}

/// The arm census sees an allowlisted AUTHOR whose recent claims sit in a
/// group its operator does not write: before the allowance it is UNBOUND;
/// after it, it is not UNBOUND but OUT-OF-SCOPE, and `--apply` refuses
/// (REFUSED-OUT-OF-SCOPE, nothing armed) unless `--allow-unbound-writers`.
///
/// Verified to fail: the out-of-scope list not read by the `--apply` gate
/// (the plain `--apply` arms).
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_lists_an_allowlisted_author_outside_its_operators_groups(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (s, s_group) = fixture::seed_agent_with_group(&pool, "service").await;
    let client = client_for(&pool, s, "service").await;
    insert_claim(&pool, s, s_group).await.expect("S as itself");

    let before = run_op(&pool, &["arm-operator-binding"]).await;
    assert!(
        before.stdout.contains(&format!("UNBOUND\t{s}\t1 claim(s)")),
        "CALIBRATION: {}",
        before.show()
    );
    allow_direct(&pool, client, human).await;

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        !dry.stdout.contains(&format!("UNBOUND\t{s}")),
        "{}",
        dry.show()
    );
    assert!(
        dry.stdout
            .contains(&format!("OUT-OF-SCOPE\t{s}\t{s_group}\t1 claim(s)")),
        "{}",
        dry.show()
    );
    let refused = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert_eq!(refused.code, 1, "{}", refused.show());
    assert!(
        refused.stdout.contains("REFUSED-OUT-OF-SCOPE"),
        "{}",
        refused.show()
    );
    assert!(!armed(&pool).await, "a refused --apply must not arm");
    let forced = run_op(
        &pool,
        &["arm-operator-binding", "--apply", "--allow-unbound-writers"],
    )
    .await;
    assert_eq!(forced.code, 0, "{}", forced.show());
    assert!(armed(&pool).await);
}

/// An allowlisted author whose recent claims all sit in its operator's group
/// is in neither list, and `--apply` arms without an override.
///
/// Verified to fail: the census rewritten to read links only (S listed
/// UNBOUND, `--apply` refused).
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_passes_an_allowlisted_author_inside_its_operators_groups(pool: PgPool) {
    let (human, human_group) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "service").await;
    let client = client_for(&pool, s, "service").await;
    allow_direct(&pool, client, human).await;
    insert_claim(&pool, s, human_group)
        .await
        .expect("S in its operator's group");

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert!(!dry.stdout.contains(&s.to_string()), "{}", dry.show());
    assert!(!dry.stdout.contains("OUT-OF-SCOPE"), "{}", dry.show());
    let applied = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    assert!(armed(&pool).await, "{}", applied.show());
}

/// With an EMPTY allowlist the census output gains nothing: a live-linked
/// agent whose recent claims sit outside its operator's groups is not listed
/// OUT-OF-SCOPE (that gap predates the allowlist and is left alone), and the
/// refusal is today's REFUSED line only.
///
/// Verified to fail: the out-of-scope list widened past the
/// `client_allowlist` label (L is listed).
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_output_is_unchanged_with_an_empty_allowlist(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (l, l_group) = fixture::seed_agent_with_group(&pool, "linked").await;
    let (u, u_group) = fixture::seed_agent_with_group(&pool, "unbound").await;
    let (_, foreign_group) = fixture::seed_agent_with_group(&pool, "foreign").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, l, human)
            .await
            .expect("l -> human");
    }
    let _ = l_group;
    insert_claim(&pool, l, foreign_group)
        .await
        .expect("L outside its operator's groups");
    insert_claim(&pool, u, u_group).await.expect("U");

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert!(
        dry.stdout.contains(&format!("UNBOUND\t{u}\t1 claim(s)")),
        "CALIBRATION: {}",
        dry.show()
    );
    assert!(!dry.stdout.contains("OUT-OF-SCOPE"), "{}", dry.show());
    let refused = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert_eq!(refused.code, 1, "{}", refused.show());
    assert!(refused.stdout.contains("REFUSED\t"), "{}", refused.show());
    assert!(
        !refused.stdout.contains("REFUSED-OUT-OF-SCOPE"),
        "{}",
        refused.show()
    );
}

/// Backlog 73085534 (ruling R-23) in the ALLOWLIST census: an allowlisted
/// service S supersedes the human's claim in a group S's operator does not
/// write. The successor inherits the human's author id, but S wrote it, so S is
/// OUT-OF-SCOPE for that group (and nothing is UNBOUND).
///
/// Verified to fail: `out_of_scope_allowlisted_writers` alone reverted to
/// attributing by `claims.agent_id` (the successor counted for the human, S
/// not listed).
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_lists_an_allowlisted_agent_that_superseded_outside_its_operators_groups(
    pool: PgPool,
) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (s, s_group) = fixture::seed_agent_with_group(&pool, "service").await;
    let client = client_for(&pool, s, "service").await;
    allow_direct(&pool, client, human).await;
    let v0 = submitted_claim(&pool, human, s_group, 0).await;

    let before = run_op(&pool, &["arm-operator-binding"]).await;
    assert!(
        !before.stdout.contains("OUT-OF-SCOPE"),
        "CALIBRATION: the human's own claim is in neither list: {}",
        before.show()
    );
    supersede_as(&pool, v0, human, s).await;

    let dry = run_op(&pool, &["arm-operator-binding"]).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains(&format!("OUT-OF-SCOPE\t{s}\t{s_group}\t1 claim(s)")),
        "S wrote the successor outside its operator's groups: {}",
        dry.show()
    );
    assert!(
        dry.stdout.contains("UNBOUND-RECENT-WRITERS\t0"),
        "{}",
        dry.show()
    );
}

/// The converse: an allowlisted service S whose only claim in the group is
/// older than the window is NOT out of scope because the in-scope human
/// superseded that claim today. The successor inherits S's author id; counting
/// it for S listed S and refused `--apply`.
///
/// Verified to fail: `out_of_scope_allowlisted_writers` alone reverted to
/// attributing by `claims.agent_id` (S listed OUT-OF-SCOPE, `--apply`
/// refused).
#[sqlx::test(migrations = "../../migrations")]
async fn arm_census_does_not_list_an_allowlisted_inherited_author_as_out_of_scope(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human").await;
    make_human(&pool, human).await;
    let (s, s_group) = fixture::seed_agent_with_group(&pool, "service").await;
    let client = client_for(&pool, s, "service").await;
    allow_direct(&pool, client, human).await;
    let v0 = submitted_claim(&pool, s, s_group, 60).await;
    supersede_as(&pool, v0, s, human).await;

    let r = run_op(&pool, &["arm-operator-binding", "--apply"]).await;
    assert!(!r.stdout.contains("OUT-OF-SCOPE"), "{}", r.show());
    assert!(!r.stdout.contains(&s.to_string()), "{}", r.show());
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(armed(&pool).await, "{}", r.show());
}
