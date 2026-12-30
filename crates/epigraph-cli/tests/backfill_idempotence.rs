//! `epigraph-tenancy-backfill` — idempotence, resumability and the `verify`
//! exit code.
//!
//! # These tests invoke the real binary
//!
//! Every assertion here runs the compiled `epigraph-tenancy-backfill` via
//! `CARGO_BIN_EXE_…` against a `#[sqlx::test]` database. Reimplementing the
//! backfill's SQL in the test and asserting on that would be a tautology: it
//! would pass against a binary that had been deleted. The cost is that these
//! are slower and need `DATABASE_URL` set; the benefit is that they test the
//! thing that ships.
//!
//! # What the exit code means
//!
//! `verify`'s non-zero exit **is** the contract — migration 070's header names
//! it as the guard that replaces an in-transaction check (the plan calls that
//! file 066; `migrations/README.md` pins it at 070), and PR-16's acceptance
//! runs it as a deploy pre-flight. So it is asserted directly, not via stdout
//! parsing.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const WORLD: Uuid = Uuid::nil();
const BIN: &str = env!("CARGO_BIN_EXE_epigraph-tenancy-backfill");

/// Run the binary against `pool`'s database. Returns `(exit_code, stderr)`.
///
/// **Both DSN variables are set explicitly.** PR-15 taught this binary to
/// prefer `MAINTENANCE_DATABASE_URL`, and `Command::env` adds to the parent
/// environment rather than replacing it — so an inherited value would point the
/// subprocess at a different database than the `#[sqlx::test]` template just
/// seeded, and every assertion here would pass or fail for reasons unrelated to
/// the code. Setting it also means the ordinary path through these tests
/// exercises the *configured* maintenance DSN rather than the WARN fallback.
async fn run_backfill(pool: &PgPool, args: &[&str]) -> (i32, String) {
    let url = fixture::database_url_for(pool).await;
    run_backfill_with_maintenance_dsn(pool, args, &url).await
}

/// [`run_backfill`] with an explicit `MAINTENANCE_DATABASE_URL`, so the
/// database-name guard can be exercised through the real binary.
async fn run_backfill_with_maintenance_dsn(
    pool: &PgPool,
    args: &[&str],
    maintenance_url: &str,
) -> (i32, String) {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", maintenance_url)
        // Quiet: these tests care about exit codes and database state, and the
        // binary's INFO logging is per-batch.
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn epigraph-tenancy-backfill");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A claim that IS declared: owned by a real group and not public.
///
/// `claims.visibility` in this tree is `public | group` (migration 062's
/// `claims_visibility_check`), not `public | private` as the plan's prose says,
/// and `claims_group_needs_real_group` forbids `visibility = 'group'` on a
/// world- or dead-owned row. So a "private undeclared" row is not constructible
/// here at all — a non-public row is by construction already owned.
async fn seed_group_private_claim(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let mut hash = vec![0u8; 32];
    for (i, b) in content.as_bytes().iter().enumerate() {
        hash[i % 32] ^= *b;
    }
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             owner_group_id, visibility) \
         VALUES ($1, $2, $3, 0.8, $4, true, $5, 'group')",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed group-private claim");
    id
}

/// `(owner_group_id, visibility)` for one claim.
async fn tenancy_of(pool: &PgPool, id: Uuid) -> (Uuid, String) {
    sqlx::query_as("SELECT owner_group_id, visibility::text FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read tenancy")
}

/// A **legacy** claim: `('public', <world group>)`, which is the state the
/// backfill exists to clear.
///
/// # Why this now stamps world EXPLICITLY — PR-16
///
/// This helper used to name neither tenancy column and let migration 062's
/// `DEFAULT` supply the world group. Migration 074 drops that default, and an
/// undeclared insert on the test harness role now takes the seed escape hatch
/// instead — landing on `('public', <seed group>)`. Every test in this file
/// then failed on its own precondition, because the backfill targets
/// `owner_group_id = <world>` and there was nothing there.
///
/// The right fix is to construct the state rather than to widen what the
/// backfill looks for. The world-owned corpus is **historical**: it is what
/// migration 062 created on a live database, and after 074 no write path
/// produces another one. A fixture that reproduced it by omission was only ever
/// getting it by accident of the default, and would have kept passing while
/// silently testing a different row shape.
///
/// The seed group is deliberately NOT what the backfill targets, and
/// `claims_are_stamped_with_the_authors_personal_group_never_world_or_seed`
/// below is what pins that distinction.
async fn seed_undeclared_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let mut hash = vec![0u8; 32];
    for (i, b) in content.as_bytes().iter().enumerate() {
        hash[i % 32] ^= *b;
    }
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, 'public', \
                 '00000000-0000-0000-0000-000000000000'::uuid)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed legacy world-owned claim");
    id
}

async fn world_owned(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {table} WHERE owner_group_id = $1"
    ))
    .bind(WORLD)
    .fetch_one(pool)
    .await
    .expect("count world-owned")
}

/// `verify` must FAIL before the backfill and SUCCEED after.
///
/// Both halves matter. A `verify` that always exits 0 is worse than no guard,
/// because the deploy step that consumes it reads green and proceeds.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_fails_before_the_backfill_and_succeeds_after(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "undeclared").await;

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must exit non-zero while a claim is still world-owned; stderr: {stderr}"
    );
    assert!(
        stderr.contains("still owned by the world group"),
        "verify must NAME the offending rows, not just fail; stderr: {stderr}"
    );

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "run must succeed; stderr: {stderr}");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "verify must exit 0 once every entity is declared; stderr: {stderr}"
    );
}

/// `verify` FAILS while a non-superuser maintenance role (or PUBLIC) holds
/// CREATE on schema `public` (review cp3: SEC-03). Migration 125's recorder
/// gate, `epigraph_elevated_access_ready()`, and every elevation definer are
/// owned by `epigraph_maintenance`; replacing one takes its ownership AND
/// CREATE on the schema. The ownership half does not stop a maintenance login,
/// so the only barrier between an operator statement on the maintenance DSN
/// and an opened gate is that no such role may CREATE in `public` (true by
/// default since PostgreSQL 15, NOT on a cluster upgraded from an older
/// default). `verify` is the deploy pre-flight that pins it.
///
/// Verified to fail with the check removed from `verify` (exit 0 under both
/// grants).
#[sqlx::test(migrations = "../../migrations")]
async fn verify_fails_while_the_maintenance_role_may_create_in_public(pool: PgPool) {
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: verify passes on a fresh database; stderr: {stderr}"
    );

    for (grant, revoke) in [
        (
            "GRANT CREATE ON SCHEMA public TO PUBLIC",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        ),
        (
            "GRANT CREATE ON SCHEMA public TO epigraph_maintenance",
            "REVOKE CREATE ON SCHEMA public FROM epigraph_maintenance",
        ),
    ] {
        sqlx::query(grant).execute(&pool).await.expect(grant);
        let (code, stderr) = run_backfill(&pool, &["verify"]).await;
        sqlx::query(revoke).execute(&pool).await.expect(revoke);
        assert_eq!(
            code, 1,
            "{grant}: verify must fail while the maintenance role may replace the \
             recorder gate; stderr: {stderr}"
        );
        assert!(
            stderr.contains("CREATE on schema public") && stderr.contains("epigraph_maintenance"),
            "{grant}: verify must name the privilege and the role; stderr: {stderr}"
        );
    }

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: verify passes again once the grants are revoked; stderr: {stderr}"
    );
}

/// PR-15's positive acceptance: the backfill **updates the row**, and leaves a
/// row that is already declared non-public alone.
///
/// # Why this is not "does not error"
///
/// `run` reports success whether it stamped a thousand rows or none. Under
/// FORCE on an unprivileged connection it would stamp none and still exit 0 —
/// plan §4.3's R2: *"fail-closed regressions look like data loss, not errors."*
/// So the assertion is on the value in the row, per claim id, before and after.
///
/// # And why the non-public row is the interesting one
///
/// It is the row an application connection cannot see once RLS is FORCEd. Its
/// presence in the corpus is what makes the whole run non-vacuous: a binary
/// pointed at a filtered connection would not see it, and — the direction that
/// matters — would not see the *undeclared* rows either, so the positive
/// assertion above is what fails first. That the declared row comes through
/// byte-identical is the second half: the backfill's `WHERE owner_group_id =
/// <world>` guard is the only thing stopping it from declassifying a row
/// somebody deliberately restricted, and nothing else pins it.
///
/// # What this test CANNOT claim
///
/// The plan's differential — `verify` failing on an app DSN and passing on the
/// maintenance DSN — is not constructible on this tree. `epigraph_app` is
/// NOLOGIN, so there is no second role a fixture can connect as, and BOTH
/// `relrowsecurity` and `relforcerowsecurity` are false on every protected
/// table (RLS arrives in PR-17), so a non-bypass role would see every row
/// anyway and the differential would be zero by construction. Both flags are
/// named, not just FORCE: a policy filters every non-owner without `BYPASSRLS`,
/// so ENABLE alone would already produce the differential. The
/// real two-role form needs a dedicated maintenance login that is a member of
/// `epigraph_maintenance` (docs/deploy.md, "Create the maintenance login").
/// `epigraph_admin` stays a separate role.
#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_updates_the_undeclared_row_and_leaves_a_declared_one_alone(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "author").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "other").await;

    let undeclared = seed_undeclared_claim(&pool, author, "undeclared").await;
    let restricted = seed_group_private_claim(&pool, other, other_group, "restricted").await;

    // Preconditions, so a later assertion cannot pass because the fixture did
    // nothing.
    assert_eq!(
        tenancy_of(&pool, undeclared).await,
        (WORLD, "public".to_string()),
        "precondition: the undeclared claim is world-owned"
    );
    assert_eq!(
        tenancy_of(&pool, restricted).await,
        (other_group, "group".to_string()),
        "precondition: the restricted claim is declared and non-public"
    );

    // verify must FAIL, and it must fail because of the undeclared row — not
    // because the restricted row confused it.
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "verify before the backfill; stderr: {stderr}");

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "run must succeed; stderr: {stderr}");

    // THE POSITIVE ASSERTION.
    assert_eq!(
        tenancy_of(&pool, undeclared).await,
        (author_group, "public".to_string()),
        "the backfill must have UPDATED the undeclared claim to its author's personal group; \
         a run that stamped nothing also exits 0"
    );

    // THE PRESERVATION ASSERTION. `visibility = 'group'` on a row owned by a
    // real group is a deliberate restriction; the backfill's world-owner guard
    // is what keeps it from being flattened to `public`.
    assert_eq!(
        tenancy_of(&pool, restricted).await,
        (other_group, "group".to_string()),
        "the backfill must not declassify or re-own an already-declared claim"
    );

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 0, "verify after the backfill; stderr: {stderr}");
}

/// The database-name guard, end to end through the shipped binary.
///
/// A maintenance DSN pointing at a *different* database is the worst available
/// misconfiguration: it does not error, it reads zero rows and writes nowhere,
/// so `verify` reports success and `run` reports success and nothing happened.
/// It is also the realistic accident — one variable exported globally while
/// `DATABASE_URL` varies per process, or a test harness leaking its own.
///
/// This is the closest this tree can get to the plan's app-DSN-vs-maintenance-DSN
/// differential, and unlike that one it is testable today: the refusal is
/// keyed on configuration, not on a role and not on whether any table carries
/// row security. Both of those are fixed on this tree — `epigraph_app` is
/// NOLOGIN and no relation in `public` has RLS at head 91 — so a role-keyed
/// differential would have zero measurable difference by construction.
#[sqlx::test(migrations = "../../migrations")]
async fn a_maintenance_dsn_naming_another_database_is_refused(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let undeclared = seed_undeclared_claim(&pool, agent, "undeclared").await;

    // `postgres` exists on every cluster and is never this test's template DB.
    let url = fixture::database_url_for(&pool).await;
    let elsewhere = url.rsplit_once('/').expect("DSN has a path").0.to_string() + "/postgres";

    let (code, stderr) = run_backfill_with_maintenance_dsn(
        &pool,
        &["run", "--legacy-owner", "operator"],
        &elsewhere,
    )
    .await;
    assert_ne!(
        code, 0,
        "a maintenance DSN on another database must refuse, not silently no-op; stderr: {stderr}"
    );
    // The QUOTED form, not the bare token. `resolve_maintenance_url` formats
    // the offending database with `{maint_db:?}`, so `"postgres"` can only come
    // from the mismatch itself — whereas a bare `postgres` also matches the
    // `postgres://` scheme in any DSN echoed to stderr, which would let this
    // assertion keep passing after the message stopped naming the database.
    assert!(
        stderr.contains("\"postgres\"") && stderr.contains("MAINTENANCE_DATABASE_URL"),
        "the refusal must name the variable and the mismatched database so it is \
         actionable: {stderr}"
    );

    // And it must have refused BEFORE doing anything.
    assert_eq!(
        tenancy_of(&pool, undeclared).await,
        (WORLD, "public".to_string()),
        "a refused run must not have written"
    );
}

/// Running the backfill twice must leave the database byte-identical.
///
/// Idempotence is what makes a `kill -9` recoverable, so it is load-bearing
/// rather than hygiene. The assertion is on the actual `(id, owner_group_id,
/// visibility)` tuples, not on a row count — a second pass that re-stamped
/// every row to a *different* owner would keep the counts identical.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_run_changes_nothing(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    for i in 0..5 {
        seed_undeclared_claim(&pool, agent, &format!("claim {i}")).await;
    }

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "first run: {stderr}");

    let after_first: Vec<(Uuid, Uuid, String)> =
        sqlx::query_as("SELECT id, owner_group_id, visibility::text FROM claims ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("snapshot after first run");
    assert_eq!(after_first.len(), 5, "the fixture must actually seed rows");

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "second run: {stderr}");

    let after_second: Vec<(Uuid, Uuid, String)> =
        sqlx::query_as("SELECT id, owner_group_id, visibility::text FROM claims ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("snapshot after second run");

    assert_eq!(
        after_first, after_second,
        "a second run must be a no-op; the backfill is re-run after any interruption"
    );
}

/// Resumability: a cursor left mid-walk resumes rather than restarting, and the
/// end state is the same as an uninterrupted run.
///
/// `kill -9` is simulated by doing what a `kill -9` leaves behind — a committed
/// batch and a committed cursor, with the remaining rows untouched. That is the
/// honest simulation: the binary commits the cursor in the SAME transaction as
/// its batch, so no other intermediate state is reachable.
#[sqlx::test(migrations = "../../migrations")]
async fn an_interrupted_run_resumes_from_its_cursor(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    for i in 0..6 {
        seed_undeclared_claim(&pool, agent, &format!("claim {i}")).await;
    }

    // A batch size of 2 over 6 rows guarantees the walk is genuinely multi-batch;
    // a single-batch walk would make "resumes" vacuous.
    let (code, stderr) = run_backfill(
        &pool,
        &["run", "--legacy-owner", "operator", "--batch-size", "2"],
    )
    .await;
    assert_eq!(code, 0, "run: {stderr}");
    assert_eq!(world_owned(&pool, "claims").await, 0);

    // Now rewind: return three claims to the undeclared state and reset the
    // cursor to just before them, exactly as a crash mid-walk would leave it.
    let rewind: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims ORDER BY id OFFSET 3")
        .fetch_all(&pool)
        .await
        .expect("pick rows to rewind");
    assert_eq!(rewind.len(), 3);
    sqlx::query("UPDATE claims SET owner_group_id = $1, visibility = 'public' WHERE id = ANY($2)")
        .bind(WORLD)
        .bind(&rewind)
        .execute(&pool)
        .await
        .expect("rewind rows");
    let resume_from: Uuid =
        sqlx::query_scalar("SELECT id FROM claims ORDER BY id OFFSET 2 LIMIT 1")
            .fetch_one(&pool)
            .await
            .expect("pick cursor");
    sqlx::query(
        "UPDATE tenancy_backfill_progress SET last_id = $1, complete = false WHERE entity = 'claims'",
    )
    .bind(resume_from)
    .execute(&pool)
    .await
    .expect("rewind cursor");

    assert_eq!(
        world_owned(&pool, "claims").await,
        3,
        "precondition: three rows are undeclared again"
    );

    let (code, stderr) = run_backfill(
        &pool,
        &["run", "--legacy-owner", "operator", "--batch-size", "2"],
    )
    .await;
    assert_eq!(code, 0, "resumed run: {stderr}");
    assert_eq!(
        world_owned(&pool, "claims").await,
        0,
        "a resumed run must finish the walk from its cursor"
    );
}

/// The backfill stamps the AUTHOR'S PERSONAL GROUP — not `world`, and
/// **not `seed`**.
///
/// PR-12's scope recon says "stamp the SEED group, not `world`". That is wrong
/// for the backfill and wrong in the dangerous direction: seed is migration
/// **074 arm 4**'s `epigraph_seed`-role escape hatch (062: *"Migration 074 arm
/// 4 stamps THIS"*), 074 is PR-16, and plan D2 requires the author's personal
/// group. Stamping seed would still satisfy acceptance A4 literally, so no
/// acceptance query in the plan would catch it — while leaving every claim
/// owned by a group with zero `group_memberships` rows by design.
///
/// This test is what catches it.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_are_stamped_with_the_authors_personal_group_never_world_or_seed(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "author").await;
    let claim = seed_undeclared_claim(&pool, agent, "mine").await;

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "run: {stderr}");

    let (owner, vis): (Uuid, String) =
        sqlx::query_as("SELECT owner_group_id, visibility::text FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read stamped claim");

    assert_eq!(
        owner, group,
        "D2: owner_group_id must be the AUTHOR'S personal group"
    );
    assert_eq!(
        vis, "public",
        "D2: pre-existing rows were already world-readable, so `public` is a \
         no-op declaration rather than a new disclosure"
    );

    let seed: Option<Uuid> = sqlx::query_scalar("SELECT id FROM groups WHERE kind = 'seed'")
        .fetch_optional(&pool)
        .await
        .expect("read seed group");
    let seed = seed.expect("migration 062 seeds the seed group");
    assert_ne!(owner, seed, "the seed group is PR-16's, not the backfill's");
    assert_ne!(owner, WORLD, "world is a shape constant, never an owner");

    // The owner must be a group the author can actually READ BACK — the
    // property that stamping seed would silently destroy.
    let live_members: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(owner)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("count memberships");
    assert_eq!(
        live_members, 1,
        "the stamped owner must be a group the author is a LIVE member of, or the \
         backfill has produced a corpus nobody can read"
    );
}

/// An author with no personal group gets one — the ~1,198 orphan-agent case
/// migration 057 documents, and the single largest piece of work PR-12's
/// *Files* line does not mention.
///
/// `AgentRepository::ensure_personal_group` is only ever called from the OAuth
/// mint path and the MCP server's agent resolution, so an agent that has never
/// authenticated has no group and its claims have no derivable owner.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_with_no_personal_group_is_given_one(pool: PgPool) {
    let orphan = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(orphan)
        .bind(vec![11u8; 32])
        .execute(&pool)
        .await
        .expect("seed orphan agent");
    let claim = seed_undeclared_claim(&pool, orphan, "orphan's claim").await;

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM groups WHERE kind = 'personal' AND created_by_agent_id = $1",
    )
    .bind(orphan)
    .fetch_one(&pool)
    .await
    .expect("count groups");
    assert_eq!(before, 0, "precondition: the agent has no personal group");

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "run: {stderr}");

    let (owner, vis): (Uuid, String) =
        sqlx::query_as("SELECT owner_group_id, visibility::text FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read stamped claim");
    assert_ne!(owner, WORLD, "the orphan's claim must have a real owner");
    assert_eq!(vis, "public");

    let did_key: String = sqlx::query_scalar("SELECT did_key FROM groups WHERE id = $1")
        .bind(owner)
        .fetch_one(&pool)
        .await
        .expect("read group");
    assert_eq!(
        did_key,
        format!("did:epigraph:personal:{orphan}"),
        "a materialized personal group must carry the canonical did_key that \
         `ensure_personal_group` derives, or migration 071's shim cannot find it"
    );

    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL AND role = 'admin'",
    )
    .bind(owner)
    .bind(orphan)
    .fetch_one(&pool)
    .await
    .expect("count membership");
    assert_eq!(
        live, 1,
        "a materialized personal group without a live admin membership is a black \
         hole: the author could not read back their own corpus"
    );
}

/// A claim author whose personal membership is REVOKED is NOT revived by a run
/// of the backfill (batch F).
///
/// The previous copy of the membership statement was narrowed to "no LIVE
/// membership" and ended in `DO UPDATE SET revoked_at = NULL`, so exactly this
/// author — revoked, no live row — was the one it revived. It now inserts only
/// where the author has no row of any state, the contract migration 105 gives
/// `epigraph_ensure_personal_group`. The claim is still stamped: the group row
/// exists and owns it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoked_author_is_not_revived_by_the_backfill(pool: PgPool) {
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(vec![12u8; 32])
        .execute(&pool)
        .await
        .expect("seed agent");
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ('personal:' || $1::text, 'did:epigraph:personal:' || $1::text, ''::bytea, \
                 'personal', $1) RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed personal group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role, \
                                        revoked_at) \
         VALUES ($1, $2, ''::bytea, 0, 'admin', now())",
    )
    .bind(group)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("seed revoked membership");
    let claim = seed_undeclared_claim(&pool, agent, "a revoked author's claim").await;

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "run: {stderr}");

    let (live, revoked): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE revoked_at IS NULL), \
                count(*) FILTER (WHERE revoked_at IS NOT NULL) \
           FROM group_memberships WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("membership state");
    assert_eq!(
        (live, revoked),
        (0, 1),
        "the backfill must leave a revoked membership revoked"
    );
    let (owner, _vis) = tenancy_of(&pool, claim).await;
    assert_eq!(
        owner, group,
        "the claim is still owned by the author's personal group"
    );
}

/// The backfill REFUSES to run if migration 070 is not armed.
///
/// The backfill relies on arm (d) to reach the 17 claim-derived tables. Without
/// it, `UPDATE claims` stamps the roots and propagates to nothing, while
/// `tenancy_backfill_progress` reports every entity complete — a silent
/// half-backfill whose only symptom is world-owned evidence nobody looks at.
#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_refuses_to_run_without_migration_070(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "claim").await;

    sqlx::query("ALTER TABLE claims DISABLE TRIGGER claims_propagate_tenancy")
        .execute(&pool)
        .await
        .expect("disable the propagation trigger");

    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_ne!(
        code, 0,
        "the backfill must refuse to start with arm (d) disabled; stderr: {stderr}"
    );
    assert!(
        stderr.contains("claims_propagate_tenancy"),
        "the refusal must name the missing trigger so it is actionable; stderr: {stderr}"
    );
    assert_eq!(
        world_owned(&pool, "claims").await,
        1,
        "refusing must mean writing nothing, not writing half"
    );
}

/// `--dry-run` reports and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn dry_run_writes_nothing(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "claim").await;

    let (code, stderr) =
        run_backfill(&pool, &["run", "--legacy-owner", "operator", "--dry-run"]).await;
    assert_eq!(code, 0, "dry run: {stderr}");
    assert_eq!(
        world_owned(&pool, "claims").await,
        1,
        "--dry-run must not stamp anything"
    );
}

// `a_legacy_ownership_row_is_transcribed_and_clears_verify` lived here until
// PR-22, and it is DELETED rather than ported.
//
// It reproduced the production shape a pre-071 `ownership` row leaves behind —
// a claim still `('public', world)` with no `tenancy_transcription_log` entry,
// manufactured by disabling the transcription trigger for one INSERT — and
// asserted that `run`'s `transcribe_legacy_ownership` pass cleared it and that
// `verify` went from exit 1 to exit 0 across it.
//
// PR-22 retires all three of those: the pass, the two `verify` checks it
// cleared, and (in migration 084) the table itself. The subject is gone in every
// direction.
//
// THE GATE DID NOT GO WITH THEM. Migration 084's second pre-flight carries the
// `unlogged` predicate verbatim and RAISEs on it, so the condition this test
// asserted `verify` reports is now the condition the DROP refuses to run under —
// checked on the database being deployed rather than in a suite an operator has
// to remember to run. The refusal and its passing control are
// `epigraph-db/tests/retire_ownership_preflight.rs::pre_flight_2_refuses_an_untranscribed_non_public_row`
// and `::pre_flight_2_passes_when_the_non_public_row_is_logged`.

/// `verify` fails if migration 070's `SECURITY DEFINER` bodies were not
/// re-owned to `epigraph_maintenance`.
///
/// # Why this check exists at all
///
/// The migration wraps its `ALTER FUNCTION … OWNER TO epigraph_maintenance`
/// in `IF EXISTS (SELECT 1 FROM pg_roles …)` and SILENTLY no-ops when the role is
/// absent — which migration 060 makes possible on purpose, because it only
/// `RAISE NOTICE`s when the migration role lacks `CREATEROLE`. The consequence is
/// invisible at deploy time: 070's arm (b) becomes RLS-filtered at PR-17 and
/// stamps a private endpoint PUBLIC — a leak, not an error. Nothing anywhere
/// asserted the ALTER had happened. (071's shim was the second, opposite
/// consequence — a total write outage on `ownership` — until PR-22 retired both
/// the shim and the table.)
///
/// A hard failure inside the migration would be wrong — a failed migration
/// records no row, so a missing role would become a permanent restart loop — so
/// the assertion lives in the one place an operator can act on it: `verify`,
/// whose exit code is the week-11c pre-flight.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_fails_when_a_definer_body_is_not_maintenance_owned(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");

    // Reproduce the missing-role deploy: the function exists but was never
    // re-owned.
    sqlx::query("ALTER FUNCTION public.epigraph_node_tenancy(uuid, text) OWNER TO epigraph_app")
        .execute(&pool)
        .await
        .expect("re-own the oracle to the app role");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must refuse a deploy whose SECURITY DEFINER bodies are app-owned; \
         stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("epigraph_node_tenancy") && stderr.contains("epigraph_maintenance"),
        "and it must NAME the function and the required owner, or an operator \
         cannot act on it; stderr:\n{stderr}"
    );
}

/// The definer check keys on `pg_has_role(owner, 'epigraph_maintenance',
/// 'MEMBER')`, not on `rolname = 'epigraph_maintenance'` — so a SUPERUSER-owned
/// body PASSES.
///
/// This is the counterpart of the test above and it is what stops that gate
/// from blocking a valid deploy. `epigraph_definer_bypass()` (migration 067) is
/// `pg_has_role(current_user, 'epigraph_maintenance', 'MEMBER')` evaluated as
/// the function owner, and `pg_has_role` is true of a superuser for every role.
/// String equality would have been strictly stricter than the runtime control
/// it protects, and the documented remedy ("re-apply 070") would not have
/// cleared it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_superuser_owned_definer_body_satisfies_verify(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");

    let superuser: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&pool)
        .await
        .expect("read current_user");
    let is_super: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&pool)
            .await
            .expect("read rolsuper");
    assert!(
        is_super,
        "this test's premise is that the test connection is a superuser; it is not \
         ({superuser}), so re-derive the case rather than deleting the assertion"
    );

    sqlx::query(&format!(
        "ALTER FUNCTION public.epigraph_node_tenancy(uuid, text) OWNER TO \"{superuser}\""
    ))
    .execute(&pool)
    .await
    .expect("re-own the oracle to the superuser");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "a superuser-owned body satisfies epigraph_definer_bypass(), so verify must \
         NOT block it — the check mirrors the runtime control, it does not exceed it; \
         stderr:\n{stderr}"
    );
}

// ===========================================================================
// The stale cross-group edge — the shape migration 072 makes expressible but
// does not reconcile
// ===========================================================================

/// An edge with the tenancy of the `('group', G, co_owner = NULL)` shape,
/// written WITHOUT touching `source_id` / `target_id`.
///
/// That omission is the whole point. `edges_tenancy_meet` is
/// `BEFORE INSERT OR UPDATE OF source_id, target_id`, so an UPDATE that names
/// neither column never fires arm (b) and the tuple is stored verbatim. It is
/// the only way to construct the population from a `#[sqlx::test]` database:
/// every one of those runs migrations 001→073, so 070's arm (d) body is created
/// and immediately replaced by 072's, and no test can ever run a privatization
/// against the body that produced these rows in the first place.
async fn force_edge_tenancy(pool: &PgPool, edge: Uuid, owner: Uuid, co_owner: Option<Uuid>) {
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $1, co_owner_group_id = $2 \
         WHERE id = $3",
    )
    .bind(owner)
    .bind(co_owner)
    .bind(edge)
    .execute(pool)
    .await
    .expect("force edge tenancy without touching the endpoint columns");
}

/// A `visibility = 'public'` claim owned by a REAL group.
///
/// Not `fixture::seed_public_claim`, which owns its claim by the world group —
/// that is the pre-backfill shape and `verify`'s `residual("claims")` check
/// counts it as an undeclared row, so it would fail this test for an unrelated
/// reason and destroy the clean-corpus baseline the negative controls rest on.
/// `('public', <real group>)` is what the backfill actually produces:
/// [`claims_are_stamped_with_the_authors_personal_group_never_world_or_seed`]
/// pins that.
async fn seed_public_claim_owned_by(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    content: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    let mut hash = vec![0u8; 32];
    for (i, b) in content.as_bytes().iter().enumerate() {
        hash[i % 32] ^= *b;
    }
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim owned by a real group");
    id
}

async fn seed_cross_group_edge(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', \
                 jsonb_build_object('created_by', $3::text, 'strength', 0.7)) \
         RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(Uuid::new_v4().to_string())
    .fetch_one(pool)
    .await
    .expect("insert edge")
}

/// `verify` must FLAG an edge that joins two group-private endpoints in
/// different groups while carrying no co-owner — and must NOT flag the two
/// legitimate shapes beside it.
///
/// # Why this is a `verify` check and not a statement in migration 072
///
/// The row is reachable under migration 070 alone, with **no cross-owner
/// write**: arm (b) stamps `('group', G)` while both endpoints are in G, then
/// one endpoint moves to H and 070's arm (d) — `ELSE NULL AS g`, guarded by
/// `AND m.g IS NOT NULL` — skips it. 070's header calls that fail-closed and
/// says "072 resolves it properly with `co_owner_group_id`". 072 resolves it
/// for FUTURE transitions; it reconciles nothing already stored, and under
/// `Viewer::edge_predicate_fragment` the `co_owner_group_id IS NULL` disjunct
/// then hands the row to every member of G.
///
/// A bulk reconciliation inside 072 was rejected: 072 holds ACCESS EXCLUSIVE on
/// `edges` for its `ADD COLUMN`, `SET LOCAL lock_timeout` bounds acquisition
/// and not hold, and `edges_co_owner_shape` is enforced on new writes despite
/// shipping `NOT VALID` — so a bad CASE would raise 23514 mid-migration, record
/// no sqlx row, and re-run on every restart. Plan §6.5 puts this same meet in
/// `repos/privatization.rs::seal_boundary_edges`, a batched resumable function
/// scoped to `batch_ids`, which is PR-18's.
///
/// # The controls
///
/// The negatives are what make the positive mean something. `leaky_edges`, the
/// check that already existed, filters `e.owner_group_id = WORLD` and therefore
/// cannot see this shape at all — so a check that merely "fails on a corpus
/// with edges in it" would look identical to a correct one.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_flags_a_cross_group_edge_that_carries_no_co_owner(pool: PgPool) {
    let (agent_g, group_g) = fixture::seed_agent_with_group(&pool, "g").await;
    let (agent_h, group_h) = fixture::seed_agent_with_group(&pool, "h").await;

    let g1 = fixture::seed_group_claim(&pool, agent_g, group_g, "g one").await;
    let g2 = fixture::seed_group_claim(&pool, agent_g, group_g, "g two").await;
    let h1 = fixture::seed_group_claim(&pool, agent_h, group_h, "h one").await;
    let pub1 = seed_public_claim_owned_by(&pool, agent_g, group_g, "public one").await;

    // NEGATIVE CONTROL 1 — same-group edge, correctly single-owner.
    let same_group = seed_cross_group_edge(&pool, g1, g2).await;
    // NEGATIVE CONTROL 2 — cross-group edge stamped CORRECTLY by 072's arm (b).
    let co_owned = seed_cross_group_edge(&pool, g1, h1).await;
    // NEGATIVE CONTROL 3 — one public endpoint: the meet is single-owner and a
    // NULL co-owner is right, so a check keyed on "NULL co-owner" alone would
    // false-positive here.
    let half_public = seed_cross_group_edge(&pool, pub1, h1).await;

    // Arm (b) must have produced exactly those three shapes, or the controls
    // are not controls.
    let co: Option<Uuid> = sqlx::query_scalar("SELECT co_owner_group_id FROM edges WHERE id = $1")
        .bind(co_owned)
        .fetch_one(&pool)
        .await
        .expect("read co_owner");
    assert_eq!(
        co,
        Some(group_h),
        "precondition: 072's arm (b) stamps a genuinely cross-group edge with a co-owner"
    );
    for (edge, label) in [(same_group, "same-group"), (half_public, "half-public")] {
        let co: Option<Uuid> =
            sqlx::query_scalar("SELECT co_owner_group_id FROM edges WHERE id = $1")
                .bind(edge)
                .fetch_one(&pool)
                .await
                .expect("read co_owner");
        assert_eq!(co, None, "precondition: a {label} edge carries no co-owner");
    }

    // The corpus is otherwise clean, so `verify` passes. This is the assertion
    // that stops the positive below from being "verify fails on any corpus".
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "the three legitimate edge shapes must NOT be flagged; stderr:\n{stderr}"
    );

    // POSITIVE — the pre-072 population, forced into place without firing
    // arm (b): owner = G, co_owner = NULL, target still private to H.
    force_edge_tenancy(&pool, co_owned, group_g, None).await;

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "a cross-group edge with no co-owner is visible to all of G while naming \
         H's private claim; verify is the deploy gate that must catch it. \
         stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("co_owner_group_id"),
        "the failure must NAME the shape so an operator can act on it; stderr:\n{stderr}"
    );

    // And the remediation the failure message prints must actually work.
    // PostgreSQL fires `UPDATE OF source_id` on column MENTION, not on value
    // change, so this no-op re-runs arm (b) and it re-derives the meet.
    sqlx::query("UPDATE edges SET source_id = source_id WHERE co_owner_group_id IS NULL")
        .execute(&pool)
        .await
        .expect("re-fire arm (b)");

    let co: Option<Uuid> = sqlx::query_scalar("SELECT co_owner_group_id FROM edges WHERE id = $1")
        .bind(co_owned)
        .fetch_one(&pool)
        .await
        .expect("read co_owner");
    assert_eq!(
        co,
        Some(group_h),
        "the documented remediation must restore the co-owner — if this fails, the \
         FAIL message in tenancy_backfill.rs::verify is telling operators to run \
         something that does not work"
    );

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "and verify must clear once the meet is restamped; stderr:\n{stderr}"
    );
}

/// The PR-24 addition to the definer-ownership pre-flight is LIVE, not a list
/// edit nobody exercises.
///
/// `verify`'s 086 entry is deferred (see
/// `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`), because plan §9.2 runs
/// this pre-flight at step 11c — before 070/071/072, and long before 086 — so an
/// unconditional entry would report `does not exist` and block a correctly
/// sequenced deploy. A gate is exactly the shape that can be *right in
/// the runbook and vacuous in CI*: if it never opened, `verify` would be green
/// for a reason unrelated to the function's ownership, and the gap 086 exists to
/// instrument would be uninstrumented again.
///
/// `#[sqlx::test(migrations = "../../migrations")]` applies 086, so the gate is
/// open here and the entry must behave exactly like the six from 070/071 —
/// asserted the same way `verify_fails_when_a_definer_body_is_not_maintenance_owned`
/// asserts theirs, by reproducing the silent no-op and requiring `verify` to
/// name the function.
///
/// Why this matters more than for 070's bodies, not less: 086's function is what
/// `ClaimRepository::hidden_claim_ids` reads `claims` through, and it reaches
/// them only via `claims_tenancy`'s definer-bypass disjunct. An app-owned body
/// is policy-filtered like any other reader, so it returns FEWER rows **with no
/// error** and the read-side suppression control degrades back toward reporting
/// nothing hidden.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_covers_the_086_read_definer_once_its_migration_is_applied(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");

    // PREMISE: the gate is OPEN on this database, i.e. the function really
    // exists. If it did not, everything below would pass for the wrong reason.
    let present: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
          WHERE n.nspname = 'public' AND p.proname = 'epigraph_claim_tenancy_by_ids')",
    )
    .fetch_one(&pool)
    .await
    .expect("read pg_proc");
    assert!(
        present,
        "086's function must exist for this test to mean anything — the entry under test is \
         skipped when it does not"
    );

    // Reproduce the missing-role deploy: 086's guarded ALTER silently no-opped,
    // so the body kept the migration runner's ownership rather than the
    // maintenance role's. `epigraph_app` stands in for any role that is not a
    // member of epigraph_maintenance.
    sqlx::query(
        "ALTER FUNCTION public.epigraph_claim_tenancy_by_ids(uuid[]) OWNER TO epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("re-own the read definer to the app role");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must refuse a deploy whose 086 read definer is app-owned — an app-owned body \
         is RLS-filtered, so it returns fewer rows with NO error and hidden_claim_ids degrades \
         to reporting nothing hidden; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("epigraph_claim_tenancy_by_ids") && stderr.contains("epigraph_maintenance"),
        "and it must NAME the function and the required owner, or an operator cannot act on \
         it; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("skipping the ownership check for public.epigraph_claim_tenancy_by_ids"),
        "the gate must be OPEN here; if verify skipped the entry, this test is \
         asserting nothing about it; stderr:\n{stderr}"
    );
}

/// The other branch of the same gate: when 086's FUNCTION is absent, `verify`
/// skips its definer body, says so, and still exits 0.
///
/// # Why this half needs its own test
///
/// [`verify_covers_the_086_read_definer_once_its_migration_is_applied`] can only
/// ever exercise the OPEN gate, because `#[sqlx::test]` applies every migration.
/// The closed branch is the one an operator actually meets — plan §9.2 runs this
/// pre-flight at step 11c, before 070/071/072, with 086 later still — and it was
/// added precisely so a correctly sequenced deploy is not blocked by a migration
/// it has not reached yet. An untested "do not block" branch is how a gate that
/// was supposed to be permissive turns out to be fatal on the one day it runs.
///
/// The fixture reproduces that state by DROPPING the function, which is exactly
/// what a pre-086 database looks like to this gate, and by deleting the version
/// row: with 086 still recorded as applied, the missing function is a failure,
/// which the first half pins.
/// [`verify_still_checks_the_086_definer_when_its_migration_row_is_missing`]
/// below pins the fact that bookkeeping alone can no longer switch it off.
///
/// The NOTE assertion is the other half. A skip that printed nothing would make
/// a green `verify` indistinguishable from "checked and passed", which is the
/// exact ambiguity 086's header claims this instrument removes.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_skips_the_086_definer_and_still_passes_before_that_migration_applies(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");

    // Reproduce "this database has not reached 086 yet" while keeping the rest
    // of the schema at head, which is the only shape this harness can build.
    sqlx::query("DROP FUNCTION public.epigraph_claim_tenancy_by_ids(uuid[])")
        .execute(&pool)
        .await
        .expect("drop the 086 read definer");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "086 is recorded as applied, so its missing function is a failure; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains(
            "FAIL: SECURITY DEFINER function public.epigraph_claim_tenancy_by_ids does not exist"
        ),
        "and verify must name it; stderr:\n{stderr}"
    );
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 86")
        .execute(&pool)
        .await
        .expect("remove the 086 bookkeeping row");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "verify must NOT block a deploy that has not applied 086 yet — §9.2 runs this \
         pre-flight at step 11c, before the migrations that install this function, and the \
         only remedy a FAIL could print there is \"apply a migration you are not supposed to \
         have applied yet\"; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("skipping the ownership check for public.epigraph_claim_tenancy_by_ids"),
        "and it must SAY it skipped, or a green verify cannot be told apart from \"checked and \
         passed\"; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("FAIL: public.epigraph_claim_tenancy_by_ids"),
        "a skipped entry must not also be reported as a failure; stderr:\n{stderr}"
    );
}

/// Bookkeeping alone cannot switch the 086 check off: a database that HAS the
/// function but has lost its `_sqlx_migrations` row is still checked.
///
/// # Why this case exists (PR-24 land phase)
///
/// The first draft of this gate asked `_sqlx_migrations` whether version 86 was
/// recorded applied. Function-present/row-absent is not a contrived state:
/// deleting the version row is the documented way to clear a checksum mismatch,
/// and a dump/restore or a baselined database can carry the function with no row
/// at all. `migrations/README.md` already documents the same class of drift in
/// the other direction for 013. On the bookkeeping gate such a database would
/// have SKIPPED the only catalog check for a silently no-opped
/// `ALTER FUNCTION ... OWNER TO` and `verify` would still have exited 0 — a green
/// pre-flight over a possibly app-owned definer frame, which is precisely the
/// failure 086's registration exists to prevent.
///
/// So the gate reads `pg_proc`. This test pins that: the fixture removes the
/// version row AND re-owns the body to a non-maintenance role, and `verify` must
/// still FAIL and name the function.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_still_checks_the_086_definer_when_its_migration_row_is_missing(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");

    let removed = sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 86")
        .execute(&pool)
        .await
        .expect("remove the 086 bookkeeping row")
        .rows_affected();
    assert_eq!(
        removed, 1,
        "the fixture must actually remove the version-86 row, or this test proves nothing"
    );

    sqlx::query(
        "ALTER FUNCTION public.epigraph_claim_tenancy_by_ids(uuid[]) OWNER TO epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("re-own the read definer to the app role");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "the function EXISTS, so its ownership must still be checked however the migration \
         bookkeeping reads. A gate keyed on _sqlx_migrations would exit 0 here, over an \
         app-owned definer frame; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("FAIL: public.epigraph_claim_tenancy_by_ids"),
        "and the failure must name the function; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("skipping the ownership check for public.epigraph_claim_tenancy_by_ids"),
        "a present function must never be skipped; stderr:\n{stderr}"
    );
}

// `verify_covers_the_089_stamping_definer_once_its_migration_is_applied`
// exercised 089's deferred definer entry until migration 354 dropped the
// definer with the harvester tables.

/// The migration-092 addition to the definer-ownership pre-flight is LIVE, not a
/// list edit nobody exercises.
///
/// # Why this entry matters more than the three beside it
///
/// `epigraph_group_roster_admits_principal` is in
/// `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` for the structural reason
/// 083/086/089 are: plan §9.2 runs this pre-flight at step 11c, and 092 is later
/// than every migration 11c applies, so an unconditional entry would report
/// `does not exist` and block a correctly sequenced deploy.
///
/// The other three entries guard bodies that ask `EXISTS`. An RLS-filtered read
/// answers "no", so they fail toward refusing — a lost write, a degraded read
/// control, a coverage gap. This body's first disjunct asks `NOT EXISTS`, so a
/// filtered read answers **yes** and the predicate ADMITS. A body owned by a
/// role that is not a member of `epigraph_maintenance` therefore does not
/// degrade migration 092's narrowing; it reverts it to migration 077's unbounded
/// arm with no error and no catalog symptom. This gate is the only instrument
/// that reports that on a real cluster, which is why the entry needs a test
/// rather than a list edit.
///
/// A presence-gated entry is exactly the shape that can be right in the runbook
/// and vacuous in CI: if the gate never opened, `verify` would stay green for a
/// reason unrelated to this function's ownership. `#[sqlx::test(migrations =
/// "../../migrations")]` applies 092, so the gate is open here; the CLOSED
/// branch is covered generically by the two 086 tests above, which pin
/// `applicable_definer_functions`' skip behaviour itself.
///
/// As with 089's entry, what is asserted is the gate's exit code and message,
/// not a behavioural difference: `epigraph_bypass()` reads `session_user`, which
/// in every `#[sqlx::test]` is the superuser, so the re-own below changes the
/// CATALOG and not this suite's observable behaviour — the pre-existing finding
/// `F-PR12-ci-runs-as-superuser-so-the-42501-arm-is-untestable`.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_covers_the_092_roster_definer_once_its_migration_is_applied(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");

    // PREMISE: the gate is OPEN on this database. Without this every assertion
    // below would pass for the wrong reason — a skipped entry.
    let present: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
          WHERE n.nspname = 'public' AND p.proname = 'epigraph_group_roster_admits_principal')",
    )
    .fetch_one(&pool)
    .await
    .expect("read pg_proc");
    assert!(
        present,
        "092's roster predicate must exist for this test to mean anything — the entry under \
         test is skipped when it does not"
    );

    // Install an owner that is NOT a member of epigraph_maintenance: an operator
    // re-own, a restore, or a migration runner that is neither a superuser nor a
    // member, which is the state 092's guarded `DO` block can silently leave.
    sqlx::query(
        "ALTER FUNCTION public.epigraph_group_roster_admits_principal(uuid) OWNER TO epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("re-own 092's roster predicate to the app role");

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must refuse a deploy whose 092 roster predicate is owned by a role that is not \
         a member of epigraph_maintenance. Such a body reads group_memberships under row \
         security, and because its first disjunct is a NOT EXISTS an incomplete read makes it \
         ADMIT rather than refuse — migration 092's narrowing silently becomes migration 077's \
         unbounded arm again, with no runtime signal; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("epigraph_group_roster_admits_principal")
            && stderr.contains("epigraph_maintenance"),
        "and it must NAME the function and the required owner, or an operator cannot act on it; \
         stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains(
            "skipping the ownership check for public.epigraph_group_roster_admits_principal"
        ),
        "the gate must be OPEN here; if verify skipped the entry, this test is asserting nothing \
         about it; stderr:\n{stderr}"
    );
}

/// `verify` checks migration 107's EXECUTE grants to `epigraph_app`, in both
/// directions (review finding F8).
///
/// * A missing grant on the actor read is an OUTAGE, not a feature quietly
///   off: `default_decl_for_author` calls it on every claim write, so every
///   app-DSN claim write fails 42501. 107 grants it only if the app role
///   existed when 107 ran, and the ownership check passes green regardless.
/// * A grant on a link function hands the request DSN the power to record
///   operator links.
///
/// CALIBRATION: at head, after a clean run, `verify` passes.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_checks_the_operator_function_grants_to_the_app_role(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: verify passes at head; stderr:\n{stderr}"
    );

    // The app role provisioned after 107 ran: no EXECUTE on the actor read.
    sqlx::query(
        "REVOKE EXECUTE ON FUNCTION public.epigraph_operator_actor(uuid) FROM epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("revoke the read grant");
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must refuse a deploy where epigraph_app cannot call the per-write operator \
         read; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("epigraph_operator_actor") && stderr.contains("cannot EXECUTE"),
        "and it must NAME the function; stderr:\n{stderr}"
    );
    sqlx::query("GRANT EXECUTE ON FUNCTION public.epigraph_operator_actor(uuid) TO epigraph_app")
        .execute(&pool)
        .await
        .expect("restore the read grant");

    // The opposite direction: the app role may call a link function.
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION public.epigraph_link_retired_agent(uuid, uuid) TO epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("grant the link function");
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must refuse a deploy where the request DSN can record operator links; \
         stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("epigraph_link_retired_agent") && stderr.contains("CAN EXECUTE"),
        "and it must NAME the function; stderr:\n{stderr}"
    );
}

/// `verify` covers the seven definers of 074, 077 and 106, the application
/// role's EXECUTE on the five of them the request path calls and on migration
/// 118's functions, and says so when a registered
/// function is absent.
///
/// CALIBRATION: at head `verify` passes and skips no EXECUTE check, so every
/// NOTE and FAIL below is caused by the change made just before it.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_covers_the_early_definers_and_the_118_grants(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "author").await;
    seed_undeclared_claim(&pool, agent, "ordinary").await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(code, 0, "baseline run must pass; stderr:\n{stderr}");
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: verify passes at head; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("skipping the EXECUTE check"),
        "CALIBRATION: every registered signature exists at head; stderr:\n{stderr}"
    );

    // Each definer, owned by a role outside `epigraph_maintenance`, is named.
    let definers = [
        "epigraph_derived_require_tenancy()",
        "epigraph_root_require_tenancy()",
        "epigraph_is_group_creator(uuid)",
        "epigraph_ensure_personal_group(uuid)",
        "epigraph_provision_oauth_agent(bytea, text, text)",
        "epigraph_community_add_member(uuid, uuid, uuid)",
        "epigraph_community_remove_member(uuid, uuid, uuid)",
    ];
    async fn own(pool: &PgPool, signatures: &[&str], owner: &str) {
        for sig in signatures {
            sqlx::query(&format!("ALTER FUNCTION public.{sig} OWNER TO {owner}"))
                .execute(pool)
                .await
                .unwrap_or_else(|e| panic!("re-own {sig}: {e}"));
        }
    }
    own(&pool, &definers, "epigraph_app").await;
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "misowned definers fail verify; stderr:\n{stderr}");
    for sig in &definers {
        let name = &sig[..sig.find('(').expect("a signature")];
        assert!(
            stderr.contains(&format!("FAIL: public.{name} is owned by 'epigraph_app'")),
            "verify must name {name}; stderr:\n{stderr}"
        );
    }
    // And the migration that re-owns each, not another one.
    for version in ["074", "077", "106"] {
        assert!(
            stderr.contains(&format!("Re-apply {version}'s ALTER FUNCTION")),
            "verify must point at {version}; stderr:\n{stderr}"
        );
    }
    assert!(!stderr.contains("Re-apply 070"), "stderr:\n{stderr}");
    own(&pool, &definers, "epigraph_maintenance").await;
    // The round trip dropped the application role's grants with its ownership.
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "missing grants fail verify; stderr:\n{stderr}");
    for sig in &definers[2..] {
        assert!(
            stderr.contains(&format!("epigraph_app cannot EXECUTE public.{sig}")),
            "verify must name {sig}; stderr:\n{stderr}"
        );
        sqlx::query(&format!(
            "GRANT EXECUTE ON FUNCTION public.{sig} TO epigraph_app"
        ))
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("re-grant {sig}: {e}"));
    }

    // Both directions of 118's grants: a request-path function the application
    // role lost, and the approval that is a maintenance act.
    for stmt in [
        "REVOKE EXECUTE ON FUNCTION public.epigraph_refresh_token_check(bytea) FROM epigraph_app",
        "REVOKE EXECUTE ON FUNCTION public.epigraph_lockdown_privileged() FROM epigraph_app",
        "GRANT EXECUTE ON FUNCTION \
         public.epigraph_oauth_client_approve(uuid, text[], uuid, uuid) TO epigraph_app",
    ] {
        sqlx::query(stmt).execute(&pool).await.expect(stmt);
    }
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "grant drift fails verify; stderr:\n{stderr}");
    for line in [
        "epigraph_app cannot EXECUTE public.epigraph_refresh_token_check(bytea)",
        "epigraph_app cannot EXECUTE public.epigraph_lockdown_privileged()",
        "epigraph_app CAN EXECUTE public.epigraph_oauth_client_approve(uuid, text[], uuid, uuid)",
    ] {
        assert!(stderr.contains(line), "missing `{line}`; stderr:\n{stderr}");
    }
    for stmt in [
        "GRANT EXECUTE ON FUNCTION public.epigraph_refresh_token_check(bytea) TO epigraph_app",
        "GRANT EXECUTE ON FUNCTION public.epigraph_lockdown_privileged() TO epigraph_app",
        "REVOKE EXECUTE ON FUNCTION \
         public.epigraph_oauth_client_approve(uuid, text[], uuid, uuid) FROM epigraph_app",
        // An absent function: a failure while its migration is recorded, and
        // otherwise skipped and announced.
        "DROP FUNCTION public.epigraph_refresh_token_revoke_by_hash(bytea)",
    ] {
        sqlx::query(stmt).execute(&pool).await.expect(stmt);
    }
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "118 is recorded as applied, so its missing function is a failure; stderr:\n{stderr}"
    );
    // Each of the two checks names both causes: a lost function, and an undone
    // migration whose version row was kept.
    for subject in [
        "FAIL: SECURITY DEFINER function public.epigraph_refresh_token_revoke_by_hash ",
        "FAIL: public.epigraph_refresh_token_revoke_by_hash(bytea) ",
    ] {
        let line = stderr
            .lines()
            .find(|l| l.starts_with(subject))
            .unwrap_or_else(|| panic!("no line starts `{subject}`; stderr:\n{stderr}"));
        for part in [
            "_sqlx_migrations records migration 118",
            "dropped by mistake: restore the function, its owner and its grants from 118",
            "118 was undone and its row kept: there is nothing to restore",
            "Delete the row only if 118 is to be applied again",
        ] {
            assert!(line.contains(part), "missing `{part}` in: {line}");
        }
    }
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 118")
        .execute(&pool)
        .await
        .expect("unrecord 118");
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "a function whose migration is not recorded is not a failure; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains(
            "NOTE: skipping the EXECUTE check for \
             public.epigraph_refresh_token_revoke_by_hash(bytea): the function does not exist"
        ),
        "verify must say the grant is unchecked; stderr:\n{stderr}"
    );
}

// The F-089-D fragment repair (the fragment entity of `run --entity`), its strict
// and platform `verify` counts and the provenance-key offender listing
// (backlog d5e6575c) were pinned here until migration 354 dropped the
// harvester tables and the binary's fragment entity with them.

// ===========================================================================
// Registry edges — migration 258 (backlog a07c25c0)
// ===========================================================================

/// [`run_backfill`], returning `(exit_code, stdout, stderr)`.
async fn run_backfill_out(pool: &PgPool, args: &[&str]) -> (i32, String, String) {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn epigraph-tenancy-backfill");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A frame private to `group` (a legacy re-stamp or a group writer's direct
/// write; no first-party writer produces one).
async fn seed_private_frame(pool: &PgPool, group: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
         VALUES ($1, ARRAY['a','b'], $2, 'group') RETURNING id",
    )
    .bind(format!("private-frame-{}", Uuid::new_v4()))
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a group-private frame")
}

async fn seed_typed_edge(pool: &PgPool, s: (Uuid, &str), t: (Uuid, &str)) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, 'relates_to') RETURNING id",
    )
    .bind(s.0)
    .bind(s.1)
    .bind(t.0)
    .bind(t.1)
    .fetch_one(pool)
    .await
    .expect("insert edge")
}

async fn edge_tuple(pool: &PgPool, id: Uuid) -> (String, Uuid, Option<Uuid>) {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read edge tenancy")
}

/// Since migration 258 an edge's meet reads a frame, context, perspective or
/// community endpoint from its own row. An edge stamped while the oracle met
/// such a row as public (or left behind when the row was re-tenanted later) is
/// off its meet: world-owned while naming a private frame, or owned by its
/// claim's group alone. Neither of the two older edge checks sees it (they
/// read claims and evidence only). `verify` FAILS on it, the dry run of
/// `--entity registry-edges` lists it without writing, the arm re-meets it,
/// and `verify` passes. An edge that would need three groups is held and
/// keeps `verify` failing.
///
/// Verified to fail with the `.rs` changes stashed: `--entity registry-edges`
/// is not a valid value (exit 2) and `verify` exits 0 on the stale edges.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_flags_a_registry_edge_off_its_meet_and_the_registry_arm_repairs_it(pool: PgPool) {
    let (agent_g, group_g) = fixture::seed_agent_with_group(&pool, "registry-g").await;
    let (agent_h, group_h) = fixture::seed_agent_with_group(&pool, "registry-h").await;
    let (_, group_k) = fixture::seed_agent_with_group(&pool, "registry-k").await;
    let public = seed_public_claim_owned_by(&pool, agent_g, group_g, "public near a frame").await;
    let theirs = fixture::seed_group_claim(&pool, agent_h, group_h, "H's private claim").await;
    let frame = seed_private_frame(&pool, group_g).await;

    let e_world = seed_typed_edge(&pool, (public, "claim"), (frame, "frame")).await;
    let e_cross = seed_typed_edge(&pool, (frame, "frame"), (theirs, "claim")).await;
    let e_held = seed_typed_edge(&pool, (public, "claim"), (frame, "frame")).await;
    assert_eq!(
        edge_tuple(&pool, e_world).await,
        ("group".to_string(), group_g, None),
        "CALIBRATION: 258's trigger meets the frame with its own row"
    );
    assert_eq!(
        edge_tuple(&pool, e_cross).await,
        ("group".to_string(), group_g, Some(group_h)),
        "CALIBRATION: a frame of G onto H's claim is co-owned"
    );
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: the corpus is clean; stderr:\n{stderr}"
    );

    // The pre-258 stamps, written without touching the endpoint columns.
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e_world)
    .bind(WORLD)
    .execute(&pool)
    .await
    .expect("force the world-owned stamp");
    force_edge_tenancy(&pool, e_cross, group_h, None).await;

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "verify must FAIL on the stale registry edges; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("2 edge(s) with a non-public frame")
            && stderr.contains("--entity registry-edges"),
        "the failure counts them and names the remediation; stderr:\n{stderr}"
    );

    let before = (
        edge_tuple(&pool, e_world).await,
        edge_tuple(&pool, e_cross).await,
    );
    let (code, stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "registry-edges",
            "--dry-run",
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(
        stdout.contains("would re-meet 2 edge(s)") && stdout.contains("0 held"),
        "the dry run reports the edges it would re-tenant; stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("relates_to\tpublic to group\t1")
            && stdout.contains("relates_to\tgroup to co-owned\t1"),
        "by relationship and transition; stdout:\n{stdout}"
    );
    assert_eq!(
        before,
        (
            edge_tuple(&pool, e_world).await,
            edge_tuple(&pool, e_cross).await
        ),
        "the dry run writes nothing"
    );

    let (code, stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "registry-edges",
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(stdout.contains("re-met 2 edge(s)"), "stdout:\n{stdout}");
    assert_eq!(
        edge_tuple(&pool, e_world).await,
        ("group".to_string(), group_g, None),
        "the world-owned edge goes to the frame's group"
    );
    assert_eq!(
        edge_tuple(&pool, e_cross).await,
        ("group".to_string(), group_g, Some(group_h)),
        "the claim-only edge becomes co-owned"
    );
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "verify clears once they are re-met; stderr:\n{stderr}"
    );

    // An edge declared co-owned by H and K onto G's frame needs three groups:
    // held, never written, and `verify` fails on it.
    force_edge_tenancy(&pool, e_held, group_h, Some(group_k)).await;
    let (code, stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "registry-edges",
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(
        stdout.contains("re-met 0 edge(s)") && stdout.contains("1 held"),
        "stdout:\n{stdout}"
    );
    assert_eq!(
        edge_tuple(&pool, e_held).await,
        ("group".to_string(), group_h, Some(group_k)),
        "a held edge is left as it is"
    );
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "stderr:\n{stderr}");
    assert!(stderr.contains("need three groups"), "stderr:\n{stderr}");
}

/// Puts the database's function bodies back to "below 258" the way an
/// operator rolls back: the runbooks of every later migration that re-stated
/// one of 258's bodies first, newest first, then 258's own. 284 re-states
/// 258's `epigraph_propagate_tenancy()`, and 258's undo REFUSES (55000) over a
/// body that is neither 258's nor 246's; 284's own deploy notes say to run
/// `284-undo.sql` before `258-undo.sql`. A later migration that re-states one
/// of these bodies adds its runbook to the front of this list: 354 re-states
/// 284's propagation (and drops the harvester tables, which its undo
/// recreates empty); 370 re-states 354's publicize and share; 405 re-states
/// 258's oracle and 354's propagation (the agent arm); 406 re-states 370's
/// publicize and share (the paper step); 413 re-states publicize again (the
/// source-owned edge rule); 420 re-states 405's propagation (the vector store).
/// 421 re-states none of them, but its `agents` follow trigger names 405's
/// `scope_group_id`, which 405's undo drops, so 421's runbook goes before
/// 405's. 426 re-states 405's oracle (the experiment arms), so its runbook
/// goes before 421's; 472 re-states 426's oracle and 421's (the analysis arms),
/// so its runbook goes before both; 430 re-states 406's share (whose body 406's undo
/// checks), so its runbook goes before 426's; 455 re-states 430's share and
/// 413's publicize, so its runbook goes before those; 456 re-states
/// 455's share, 479 re-states 456's, 484 re-states 479's attach trigger and 554
/// 484's, so theirs go first of all: 554's, 484's, 479's, 456's. 457's INSERT trigger
/// reads a column 421's undo drops, so its runbook goes before 421's. 449
/// re-states none of them, but its vector store references 420's
/// `embedding_spaces`, so its runbook goes before 420's.
/// 470's follow triggers name columns that 426's and 405's undos drop, so its
/// runbook goes before theirs. 475 re-states 406's and 368's edge followers
/// and names the columns 405's drops, so its runbook goes before all three. 494
/// re-states 426's stamp, 472's record oracle and 475's principal rule, so its
/// runbook goes before those.
/// 476 re-states 406's paper step and asks 475's principal rule, so its
/// runbook goes before those. 503 re-states 476's merge functions, so its
/// runbook goes before that, and 517 re-states functions of 503, 476 and 406,
/// so its runbook goes before theirs.
/// 545 edits 516's, 482's and 479's bodies and 544 re-states 482's edge
/// tenancy, so their runbooks go first of all.
/// 516 re-states 455's narrowing and calls 476's functions, so its runbook goes
/// before both.
/// 482 re-states 413's edge tenancy and 455's publicize, so its runbook goes
/// before both.
/// 546 re-states 491's propagation and reads columns of 472 and 426, so its
/// runbook goes before theirs.
/// 491 re-states 420's propagation (`public.` written out), so its runbook goes
/// before 420's.
/// 519's INSERT trigger runs 421's append-only function, so its runbook goes
/// before 421's.
///
/// Each runbook is named by its full literal path: the CI shard planner maps
/// a literal path to the file it names, and a bare directory literal would
/// make this test target read every runbook.
async fn undo_to_below_258(pool: &PgPool) {
    for runbook in [
        "../../docs/runbooks/546-undo.sql",
        "../../docs/runbooks/570-undo.sql",
        "../../docs/runbooks/569-undo.sql",
        "../../docs/runbooks/545-undo.sql",
        "../../docs/runbooks/544-undo.sql",
        "../../docs/runbooks/517-undo.sql",
        "../../docs/runbooks/516-undo.sql",
        "../../docs/runbooks/503-undo.sql",
        "../../docs/runbooks/491-undo.sql",
        "../../docs/runbooks/554-undo.sql",
        "../../docs/runbooks/484-undo.sql",
        "../../docs/runbooks/482-undo.sql",
        "../../docs/runbooks/479-undo.sql",
        "../../docs/runbooks/476-undo.sql",
        "../../docs/runbooks/456-undo.sql",
        "../../docs/runbooks/455-undo.sql",
        "../../docs/runbooks/430-undo.sql",
        "../../docs/runbooks/494-undo.sql",
        "../../docs/runbooks/475-undo.sql",
        "../../docs/runbooks/472-undo.sql",
        "../../docs/runbooks/470-undo.sql",
        "../../docs/runbooks/426-undo.sql",
        "../../docs/runbooks/457-undo.sql",
        "../../docs/runbooks/519-undo.sql",
        "../../docs/runbooks/421-undo.sql",
        "../../docs/runbooks/449-undo.sql",
        "../../docs/runbooks/420-undo.sql",
        "../../docs/runbooks/413-undo.sql",
        "../../docs/runbooks/406-undo.sql",
        "../../docs/runbooks/405-undo.sql",
        "../../docs/runbooks/370-undo.sql",
        "../../docs/runbooks/354-undo.sql",
        "../../docs/runbooks/284-undo.sql",
        "../../docs/runbooks/258-undo.sql",
    ] {
        let undo =
            std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(runbook))
                .unwrap_or_else(|e| panic!("read the {runbook} runbook: {e}"));
        sqlx::raw_sql(&undo)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("run the {runbook} runbook: {e}"));
        // The runbook leaves the version row; a database below the migration has
        // none, and `verify` fails a recorded migration whose function is gone.
        let version: i64 = runbook
            .rsplit('/')
            .next()
            .and_then(|name| name.strip_suffix("-undo.sql"))
            .and_then(|version| version.parse().ok())
            .expect("a runbook is named by its version");
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
            .bind(version)
            .execute(pool)
            .await
            .expect("unrecord the migration");
    }
}

/// Below migration 258 the registry-edge check is SKIPPED and says so: this
/// pre-flight runs before a release's migrations, and on a database whose
/// oracle still meets a registry row as public every edge onto a private one
/// is off its meet until 258's own re-meet runs. The gate reads the oracle's
/// body (the catalog), so 258's undo runbook, which puts 246's body back, is
/// what "below 258" looks like here.
///
/// Verified to fail without the gate: `verify` exits 1 after the undo.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_skips_the_registry_edge_check_before_migration_258(pool: PgPool) {
    let (agent_g, group_g) = fixture::seed_agent_with_group(&pool, "registry-gate").await;
    let public = seed_public_claim_owned_by(&pool, agent_g, group_g, "public near a frame").await;
    let frame = seed_private_frame(&pool, group_g).await;
    let e = seed_typed_edge(&pool, (public, "claim"), (frame, "frame")).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .bind(WORLD)
    .execute(&pool)
    .await
    .expect("force the pre-258 world-owned stamp");
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 1,
        "CALIBRATION: at head the stale edge fails; stderr:\n{stderr}"
    );

    undo_to_below_258(&pool).await;

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "below 258 the registry-edge check must not block the pre-flight; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("skipping the registry-edge check"),
        "and it must SAY it skipped; stderr:\n{stderr}"
    );
    // The undo chain starts with 420's runbook, which drops `claim_embeddings`:
    // a table later than the pre-flight is skipped and SAID to be, never read
    // (a read fails the pre-flight on `relation does not exist`).
    assert!(
        stderr.contains("skipping the residual check for claim_embeddings"),
        "a tier-A table a later migration creates must be skipped, and say so; \
         stderr:\n{stderr}"
    );
}

/// Turn `edges_validate_refs` and `edges_ends_exist` (544) off or on inside `tx` (harness superuser): the
/// only way to write or re-stamp an edge whose endpoint no longer exists, the
/// shape a deleted endpoint leaves behind.
async fn set_ref_check(tx: &mut sqlx::PgConnection, on: bool) {
    let verb = if on { "ENABLE" } else { "DISABLE" };
    sqlx::query(&format!(
        "ALTER TABLE edges {verb} TRIGGER edges_validate_refs, {verb} TRIGGER edges_ends_exist"
    ))
    .execute(tx)
    .await
    .expect("toggle edges_validate_refs");
}

/// An edge from a private frame to an agent that does not exist cannot be
/// re-met (`edges_validate_refs` refuses a new audience for it), so the registry
/// arm SKIPS it, counts it, and still re-meets the rest; `verify` fails on it
/// with its own remediation (delete or restore), since the arm cannot fix it.
///
/// Verified to fail without the `refs_ok` guard: the arm's UPDATE aborts on
/// the reference check and `run --entity registry-edges` exits non-zero.
#[sqlx::test(migrations = "../../migrations")]
async fn the_registry_arm_skips_an_edge_with_a_dangling_endpoint(pool: PgPool) {
    let (agent_g, group_g) = fixture::seed_agent_with_group(&pool, "registry-dangling").await;
    let public = seed_public_claim_owned_by(&pool, agent_g, group_g, "public near a frame").await;
    let frame = seed_private_frame(&pool, group_g).await;
    let e_stale = seed_typed_edge(&pool, (public, "claim"), (frame, "frame")).await;
    let mut tx = pool.begin().await.expect("begin");
    set_ref_check(&mut tx, false).await;
    let e_dangling: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'frame', $2, 'agent', 'relates_to') RETURNING id",
    )
    .bind(frame)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *tx)
    .await
    .expect("insert an edge onto an agent that does not exist");
    // The pre-258 stamps (the frame counted as public).
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = ANY($1)",
    )
    .bind([e_stale, e_dangling].as_slice())
    .bind(WORLD)
    .execute(&mut *tx)
    .await
    .expect("force the pre-258 world-owned stamps");
    set_ref_check(&mut tx, true).await;
    tx.commit().await.expect("commit");

    let (code, stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "registry-edges",
        ],
    )
    .await;
    assert_eq!(
        code, 0,
        "one dangling edge must not abort the arm; stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("re-met 1 edge(s)")
            && stdout.contains("1 skipped with a dangling endpoint")
            && stdout.contains("relates_to\tskipped: dangling endpoint\t1"),
        "stdout:\n{stdout}"
    );
    assert_eq!(
        edge_tuple(&pool, e_stale).await,
        ("group".to_string(), group_g, None),
        "the other stale edge is still re-met"
    );
    assert_eq!(
        edge_tuple(&pool, e_dangling).await,
        ("public".to_string(), WORLD, None),
        "the dangling edge is not written"
    );

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "stderr:\n{stderr}");
    assert!(
        stderr.contains("1 edge(s) with a non-public frame") && stderr.contains("no longer exists"),
        "verify names the dangling edge and its own remediation; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("are not on their endpoints' meet (migration 258)"),
        "and does not send it to the arm that skips it; stderr:\n{stderr}"
    );
}

// ===========================================================================
// World-owned edges onto a non-public endpoint: the settle, its dry run and
// `verify` read the same endpoint types
// ===========================================================================

/// Force `edges` world-owned, the stamp an edge keeps when an endpoint became
/// non-public without the edge being re-met.
async fn force_world_owned(conn: &mut sqlx::PgConnection, edges: &[Uuid]) {
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = ANY($1)",
    )
    .bind(edges)
    .bind(WORLD)
    .execute(conn)
    .await
    .expect("force the world-owned stamp");
}

/// A world-owned edge from `source` onto an agent that does not exist, the
/// shape a deleted endpoint leaves behind.
async fn seed_dangling_world_edge(pool: &PgPool, source: (Uuid, &str)) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    set_ref_check(&mut tx, false).await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, 'agent', 'relates_to') RETURNING id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *tx)
    .await
    .expect("insert an edge onto an agent that does not exist");
    force_world_owned(&mut tx, &[edge]).await;
    set_ref_check(&mut tx, true).await;
    tx.commit().await.expect("commit");
    edge
}

/// One row of each endpoint type that carries its own tenancy and is neither a
/// claim, an evidence row nor an instance-wide registry, non-public in
/// `group`. `private` is a claim private to `group` (an experiment takes its
/// hypothesis's tenancy, a result its experiment's).
async fn seed_private_typed_nodes(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    private: Uuid,
) -> Vec<(Uuid, &'static str)> {
    let workflow: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, \
                                visibility) \
         VALUES (gen_random_uuid(), $1, 0, 'goal', $2, 'group') RETURNING id",
    )
    .bind(format!("settle-{}", Uuid::new_v4()))
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("workflow");
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A Private Paper', 'group', $2) RETURNING id",
    )
    .bind(format!("10.5555/settle.{}", Uuid::new_v4()))
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("paper");
    let author: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, \
                             scoped_name_key) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'Private Author', 'seed-derived', $1, \
                 sha256(gen_random_uuid()::text::bytea)) RETURNING id",
    )
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("a group author node");
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by) VALUES ($1, $2) RETURNING id",
    )
    .bind(private)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(experiment)
    .fetch_one(pool)
    .await
    .expect("experiment result");
    vec![
        (workflow, "workflow"),
        (paper, "paper"),
        (author, "agent"),
        (experiment, "experiment"),
        (result, "experiment_result"),
    ]
}

/// `verify` reads every endpoint type the settle meets, not claims and
/// evidence only: a world-owned edge onto a private workflow, paper, scoped
/// author node, experiment or experiment result FAILS it, on its own, on
/// either end; a full `run` re-stamps each and `verify` passes. The control is
/// the same edge onto an UNSCOPED agent, which is world-owned by right.
///
/// Verified to fail with `verify` reading claims and evidence only: it exits
/// 0 on the first forced edge.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_flags_a_world_edge_onto_every_endpoint_type_the_settle_meets(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "settle-types").await;
    let public = seed_public_claim_owned_by(&pool, agent, group, "public near typed nodes").await;
    let private = seed_group_private_claim(&pool, agent, group, "a private hypothesis").await;
    let nodes = seed_private_typed_nodes(&pool, agent, group, private).await;
    seed_typed_edge(&pool, (public, "claim"), (agent, "agent")).await;
    let mut edges = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let claim = (public, "claim");
        let (s, t) = if i % 2 == 0 {
            (claim, *node)
        } else {
            (*node, claim)
        };
        let e = seed_typed_edge(&pool, s, t).await;
        assert_eq!(
            edge_tuple(&pool, e).await,
            ("group".to_string(), group, None),
            "CALIBRATION: the write-time meet reads the {} row",
            node.1
        );
        edges.push(e);
    }
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: the corpus is clean; stderr:\n{stderr}"
    );

    for (e, (_, ty)) in edges.iter().zip(&nodes) {
        let mut conn = pool.acquire().await.expect("acquire");
        force_world_owned(&mut conn, &[*e]).await;
        let (code, stderr) = run_backfill(&pool, &["verify"]).await;
        assert_eq!(
            code, 1,
            "a world-owned edge onto a private {ty} must fail verify; stderr:\n{stderr}"
        );
        assert!(
            stderr.contains("1 world-owned edge(s) touch a non-public endpoint"),
            "{ty}: stderr:\n{stderr}"
        );
        force_edge_tenancy(&pool, *e, group, None).await;
    }

    let mut conn = pool.acquire().await.expect("acquire");
    force_world_owned(&mut conn, &edges).await;
    let (code, stderr) = run_backfill(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(
        code, 0,
        "a full run repairs every one and its closing verify passes; stderr:\n{stderr}"
    );
    for (e, (_, ty)) in edges.iter().zip(&nodes) {
        assert_eq!(
            edge_tuple(&pool, *e).await,
            ("group".to_string(), group, None),
            "the edge onto the private {ty} is on its meet"
        );
    }
}

/// The co-owner check reads the same endpoint types: an edge that joins a
/// claim private to H to a workflow, paper, scoped author node, experiment or
/// result private to G, with no co-owner, FAILS `verify`, and the remediation
/// it prints repairs all of them although the table also holds an edge whose
/// endpoint no longer exists (which no UPDATE can write).
///
/// Verified to fail with the check reading claims and evidence only: `verify`
/// exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_flags_a_co_ownerless_edge_of_every_endpoint_type(pool: PgPool) {
    let (agent_g, group_g) = fixture::seed_agent_with_group(&pool, "cross-types-g").await;
    let (agent_h, group_h) = fixture::seed_agent_with_group(&pool, "cross-types-h").await;
    let hypothesis = seed_group_private_claim(&pool, agent_g, group_g, "G's hypothesis").await;
    let theirs = seed_group_private_claim(&pool, agent_h, group_h, "H's private claim").await;
    let public = seed_public_claim_owned_by(&pool, agent_g, group_g, "public and dangling").await;
    let nodes = seed_private_typed_nodes(&pool, agent_g, group_g, hypothesis).await;
    let mut edges = Vec::new();
    for node in &nodes {
        let e = seed_typed_edge(&pool, *node, (theirs, "claim")).await;
        assert_eq!(
            edge_tuple(&pool, e).await,
            ("group".to_string(), group_g, Some(group_h)),
            "CALIBRATION: the write-time meet of the {} and H's claim is co-owned",
            node.1
        );
        edges.push(e);
    }
    // Two public endpoints, one of them gone: no failure of its own.
    seed_dangling_world_edge(&pool, (public, "claim")).await;
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(
        code, 0,
        "CALIBRATION: the corpus is clean; stderr:\n{stderr}"
    );

    for e in &edges {
        force_edge_tenancy(&pool, *e, group_g, None).await;
    }
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "stderr:\n{stderr}");
    assert!(
        stderr.contains(&format!("{} edge(s) join two group-private", edges.len())),
        "every type is counted; stderr:\n{stderr}"
    );

    let remediation = stderr
        .split('`')
        .find(|s| s.starts_with("UPDATE edges SET source_id = source_id"))
        .unwrap_or_else(|| panic!("no remediation statement in\n{stderr}"));
    sqlx::raw_sql(remediation)
        .execute(&pool)
        .await
        .expect("the printed remediation runs beside an edge no UPDATE can write");
    for (e, (_, ty)) in edges.iter().zip(&nodes) {
        assert_eq!(
            edge_tuple(&pool, *e).await,
            ("group".to_string(), group_g, Some(group_h)),
            "the {ty} edge is co-owned again"
        );
    }
    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 0, "stderr:\n{stderr}");
}

/// One world-owned edge whose other endpoint no longer exists does not stop a
/// full run: the settle SKIPS it (`edges_validate_refs` refuses a new audience for
/// it) and prints how many it skipped, still re-stamps the rest, and the
/// closing `verify` fails on the skipped edge with a remediation of its own.
///
/// Verified to fail without the reference guard: the settle's UPDATE aborts,
/// so the other edge stays world-owned and no `verify` runs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_full_run_skips_and_counts_a_world_edge_with_a_missing_endpoint(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "settle-dangling").await;
    let public = seed_public_claim_owned_by(&pool, agent, group, "public beside dangling").await;
    let private = seed_group_private_claim(&pool, agent, group, "private and settled").await;
    let e_stale = seed_typed_edge(&pool, (public, "claim"), (private, "claim")).await;
    let mut conn = pool.acquire().await.expect("acquire");
    force_world_owned(&mut conn, &[e_stale]).await;
    let e_dangling = seed_dangling_world_edge(&pool, (private, "claim")).await;

    let (code, stdout, stderr) =
        run_backfill_out(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert_eq!(
        edge_tuple(&pool, e_stale).await,
        ("group".to_string(), group, None),
        "the other edge is still re-stamped; stderr:\n{stderr}"
    );
    assert_eq!(
        edge_tuple(&pool, e_dangling).await,
        ("public".to_string(), WORLD, None),
        "the edge no UPDATE can write is not written"
    );
    assert!(
        stdout.contains("re-stamped 1 world-owned edge(s)")
            && stdout.contains("1 skipped with a missing endpoint"),
        "the run counts both; stdout:\n{stdout}"
    );
    assert_eq!(
        code, 1,
        "the skipped edge is residue, so the closing verify fails; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("1 world-owned edge(s) with a non-public endpoint also name an endpoint")
            && stderr.contains("no longer exists"),
        "verify counts it with its own remediation; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("world-owned edge(s) touch a non-public endpoint"),
        "and does not send it to the run that skips it; stderr:\n{stderr}"
    );
}

/// A full `run --dry-run` reports the edges its settle would re-stamp and the
/// ones it would skip, writes neither, and the run that follows re-stamps
/// exactly that many. A single-entity dry run has no settle and says nothing
/// of it.
///
/// Verified to fail with the count removed from the dry run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_full_dry_run_counts_the_edges_the_settle_would_re_stamp(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "settle-dry").await;
    let public = seed_public_claim_owned_by(&pool, agent, group, "public in a dry run").await;
    let private = seed_group_private_claim(&pool, agent, group, "private in a dry run").await;
    let e1 = seed_typed_edge(&pool, (public, "claim"), (private, "claim")).await;
    let e2 = seed_typed_edge(&pool, (private, "claim"), (public, "claim")).await;
    let mut conn = pool.acquire().await.expect("acquire");
    force_world_owned(&mut conn, &[e1, e2]).await;
    seed_dangling_world_edge(&pool, (private, "claim")).await;

    let (code, stdout, stderr) =
        run_backfill_out(&pool, &["run", "--legacy-owner", "operator", "--dry-run"]).await;
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(
        stdout.contains("would re-stamp 2 world-owned edge(s)")
            && stdout.contains("1 skipped with a missing endpoint"),
        "stdout:\n{stdout}"
    );
    for e in [e1, e2] {
        assert_eq!(
            edge_tuple(&pool, e).await,
            ("public".to_string(), WORLD, None),
            "the dry run writes nothing"
        );
    }

    let (code, stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "claims",
            "--dry-run",
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(
        !stdout.contains("world-owned edge(s)"),
        "a single-entity run settles no edge; stdout:\n{stdout}"
    );

    let (_, stdout, stderr) = run_backfill_out(&pool, &["run", "--legacy-owner", "operator"]).await;
    assert!(
        stdout.contains("re-stamped 2 world-owned edge(s)"),
        "the run writes what the dry run counted; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// `verify` names the offending rows of `claim_embeddings`, which has no `id`
/// column (its key is the claim and the vector space), once per claim, and
/// goes on to its remaining checks.
///
/// Verified to fail with the table keyed on `id`: `verify` stops with a
/// missing-column error and prints no offender.
#[sqlx::test(migrations = "../../migrations")]
async fn verify_names_a_world_owned_claim_embeddings_row(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "embedding-author").await;
    let claim = seed_undeclared_claim(&pool, agent, "undeclared, with a stored vector").await;
    // Migration 420's store, in its seeded 1536 space.
    sqlx::query(
        "INSERT INTO claim_embeddings (claim_id, space_id, vector) \
         VALUES ($1, '0d01ec9b-2228-46e1-a944-7325d8df81e0', \
                 array_fill(0.1::real, ARRAY[1536])::vector)",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("seed a stored vector");
    assert_eq!(
        world_owned(&pool, "claim_embeddings").await,
        1,
        "CALIBRATION: the vector row takes its claim's world owner"
    );

    let (code, stderr) = run_backfill(&pool, &["verify"]).await;
    assert_eq!(code, 1, "stderr:\n{stderr}");
    assert!(
        stderr.contains("1 row(s) in claim_embeddings still owned by the world group")
            && stderr.contains(&format!("claim_embeddings.claim_id = {claim}")),
        "the offender is named; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("verify: "),
        "and verify reaches its own summary; stderr:\n{stderr}"
    );
}

/// Below migration 258 the registry arm refuses to WRITE when asked for by
/// name: the database's own re-meets still meet a registry row as public
/// there, and 258's section 4 performs this re-meet when it applies. Its dry
/// run is allowed and is the pre-migration measurement.
///
/// Verified to fail without the gate: the arm re-meets the edge and exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn the_registry_arm_refuses_to_write_before_migration_258(pool: PgPool) {
    let (agent_g, group_g) = fixture::seed_agent_with_group(&pool, "registry-pre").await;
    let public = seed_public_claim_owned_by(&pool, agent_g, group_g, "public near a frame").await;
    let frame = seed_private_frame(&pool, group_g).await;
    let e = seed_typed_edge(&pool, (public, "claim"), (frame, "frame")).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(e)
    .bind(WORLD)
    .execute(&pool)
    .await
    .expect("force the pre-258 world-owned stamp");
    undo_to_below_258(&pool).await;

    let (code, stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "registry-edges",
            "--dry-run",
        ],
    )
    .await;
    assert_eq!(
        code, 0,
        "the dry run is allowed below 258; stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("would re-meet 1 edge(s)") && stdout.contains("258 is not applied"),
        "and is labelled as the pre-migration measurement; stdout:\n{stdout}"
    );

    let (code, _stdout, stderr) = run_backfill_out(
        &pool,
        &[
            "run",
            "--legacy-owner",
            "operator",
            "--entity",
            "registry-edges",
        ],
    )
    .await;
    assert_ne!(code, 0, "below 258 the write is refused; stderr:\n{stderr}");
    assert!(
        stderr.contains("migration 258") && stderr.contains("has not been applied"),
        "stderr:\n{stderr}"
    );
    assert_eq!(
        edge_tuple(&pool, e).await,
        ("public".to_string(), WORLD, None),
        "and nothing is written"
    );
}
