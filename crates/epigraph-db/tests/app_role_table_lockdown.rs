//! Migration 118 (batch W11): the application role loses direct UPDATE/DELETE
//! on credential and ledger tables, measured AS the application role.
//!
//! Every write under test runs on a pool whose connections are
//! `SET SESSION AUTHORIZATION epigraph_app` (non-bypassing; `session_user` is
//! then `epigraph_app`, which is what 118's privilege test reads). Fixtures are
//! seeded and read back on the superuser pool.
//!
//! The first test is a CATALOG RATCHET: no public table may be both without row
//! security and UPDATE/DELETE-able by `epigraph_app`, unless it is on
//! [`ALLOWLIST`] with a reason. The allowlist must also stay exact: an entry
//! that no longer violates fails the test until it is removed, so the list only
//! shrinks.
//!
//! # Verified to fail
//!
//! Each mutation of migration 118 applied alone, then restored and rebuilt:
//!
//! * `oauth_clients` dropped from the credential REVOKE: fails
//!   `no_rowless_table_is_app_writable_unless_allowlisted` and
//!   `credential_and_ledger_tables_refuse_direct_app_writes`.
//! * rotation as check-then-update (SELECT the live row, then UPDATE by hash):
//!   fails `concurrent_rotations_of_one_token_admit_exactly_one` (8 of 8
//!   rotations succeeded with a 50 ms gap between the two statements; without
//!   the gap it failed 2 runs of 3, so the gap is what makes the kill
//!   deterministic, not what makes the mutant wrong).
//! * reuse detection disabled (`on_reuse` always `invalid`): fails
//!   `refresh_rotation_chains_a_family_and_reuse_revokes_it` and the
//!   concurrency test.
//! * the stale guard's condition forced false: fails
//!   `the_app_role_cannot_make_a_match_candidate_stale`.
//! * table-level UPDATE on `agents` kept: fails
//!   `agents_identity_columns_are_not_app_updatable`.
//! * the maintenance role's DELETE on the derived rows withheld: fails
//!   `the_app_role_cannot_make_a_match_candidate_stale` (42501 on
//!   `bp_messages` during the maintenance-role retirement).
//! * the rotation's `service` cap cut from 90 days to 24 hours, or its `ELSE`
//!   (agent) cap lengthened to 30 days: fails
//!   `rotation_caps_each_client_types_successor_at_its_refresh_ttl`.
//! * table-level INSERT re-granted on two writer-less tables, or column-level
//!   INSERT on one: fails `no_rowless_table_is_app_writable_unless_allowlisted`
//!   and `append_only_tables_keep_insert_and_cascades_still_clear_them`; a
//!   column-level UPDATE re-grant fails the ratchet.
//! * migration 217 (`factors` writes moved into maintenance-owned trigger
//!   definers) removed: fails
//!   `no_rowless_table_is_app_writable_unless_allowlisted` (`factors` is
//!   app-writable again and no longer allowlisted). 217's own attack tests are
//!   in `factors_write_posture.rs`.
//! * migration 345 (`bp_messages` taken off the application role, backlog
//!   9a9d6850) removed: fails
//!   `no_rowless_table_is_app_writable_unless_allowlisted` (`bp_messages` is
//!   app-writable and unlisted; NO_WRITE finds INSERT, UPDATE and DELETE) and
//!   `the_app_role_writes_no_bp_message` (the upsert and the clear succeed on
//!   the application role).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::agent_key::AgentKeyRepository;
use epigraph_db::repos::authorization_code::AuthorizationCodeRepository;
use epigraph_db::repos::authorize_session::AuthorizeSessionRepository;
use epigraph_db::repos::oauth_client::OAuthClientRepository;
use epigraph_db::repos::refresh_token::{
    RefreshCheck, RefreshRevokeReason, RefreshRotateOutcome, RefreshTokenRepository,
};
use epigraph_db::{AgentRepository, MatchCandidateRepo};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

/// Why each remaining table keeps application UPDATE/DELETE without row
/// security. One reason per class; migration 118's header names the tables it
/// closed. A table leaves this list when its privilege is revoked, its writes
/// move into a definer, or it gains row security.
const DERIVED_CLUSTER: &str = "derived clustering / theme / neighbourhood state, rebuilt by \
    jobs and the clusters routes; no credential or authority content";
const OPERATIONAL: &str = "an operational record the request path writes on the application \
    role through its repository; owner-scoped RLS is a follow-up";
const EXECUTION: &str = "INSERT kept for WorkflowExecutionRepository, and UPDATE of the state and \
    progress columns it sets (538); DELETE is revoked by 506, because no code deletes an execution";
const REGISTRY: &str = "a shared registry the request path extends on the application role \
    (entity/method/paper/type upserts)";
const SCRIPT_UPSERT: &str = "upserted by the clustering scripts (cluster_claims.py, \
    evidential_clustering.py, refine_clusters.py), which connect through maintenance_dsn(): that \
    falls back to DATABASE_URL, the application role, when MAINTENANCE_DATABASE_URL is unset";
const MATCH: &str = "UPDATE kept for the matcher upsert and decide; 118's \
    match_candidates_stale_guard refuses the transition to stale on a non-privileged \
    session and DELETE is revoked";
const COMMUNITY: &str = "rows written by 106's community definer; removal deletes in the \
    caller's statement because the maintenance role holds no DELETE (106)";

const ACTIVITY: &str = "INSERT, and UPDATE of the two columns ActivityRepository::complete sets \
    (537), which revoked DELETE; row security needs an owner on each row and is a follow-up";

const ALLOWLIST: &[(&str, &str)] = &[
    ("activities", ACTIVITY),
    ("agent_spans", OPERATIONAL),
    ("claim_themes", DERIVED_CLUSTER),
    ("cluster_centroids", SCRIPT_UPSERT),
    ("cluster_edges", DERIVED_CLUSTER),
    ("cluster_labels", SCRIPT_UPSERT),
    ("community_members", COMMUNITY),
    ("entities", REGISTRY),
    ("entity_types", REGISTRY),
    // `experiments` and `experiment_results` left this list with migration 426
    // (backlog 75d6dd3c): both carry their parent's tenancy under FORCEd row
    // security.
    ("graph_cluster_runs", DERIVED_CLUSTER),
    ("graph_clusters", DERIVED_CLUSTER),
    ("match_candidates", MATCH),
    ("method_capabilities", REGISTRY),
    ("methods", REGISTRY),
    ("webhook_subscriptions", OPERATIONAL),
    ("workflow_executions", EXECUTION),
];

/// Credential, authority and ledger tables: never allowlisted, and the
/// application role must hold neither UPDATE nor DELETE on any of them.
/// (`provenance_log` is the signed append-only ledger; `agent_capabilities`
/// holds `privileged_access` and `can_modify_policies`.)
const CLOSED: &[&str] = &[
    "_sqlx_migrations",
    "agent_capabilities",
    "agent_keys",
    // Migration 149: an authority table (which client's agent writes for which
    // human), written only through maintenance definers.
    "author_binding_clients",
    // Migration 431: an authority table (which service client's agent reads
    // a team's authority answer), written only through maintenance definers.
    "team_authority_readers",
    // Migration 165: an authority table (which role confers which group),
    // written only by maintenance definers or a guarded maintenance statement.
    "group_role_bindings",
    // Migration 250: which transaction last wrote each mass function's masses,
    // the `claim.assessed` guard's authority; written only by the masses-write
    // trigger definer, and the application role holds no privilege on it.
    "mass_function_masses_writes",
    // Migration 194 (H10): the retracted-BBA purge grants, written and cleared
    // only by `epigraph_purge_mass_functions`; the application role holds no
    // privilege on it.
    "mass_function_purge_grants",
    // Migration 213: a used agent-assertion nonce, written and pruned only by
    // `epigraph_oauth_assertion_nonce_consume`. An application DELETE would
    // re-open the replay the row closes.
    "oauth_assertion_nonces",
    "oauth_authorization_codes",
    "oauth_authorize_sessions",
    "oauth_clients",
    "provenance_log",
    // Migration 457: the pair each payload row was written under, which decides
    // where the row returns; written only by the `provenance_log` AFTER INSERT
    // definer, and the application role holds no privilege on it.
    "provenance_log_written_tenancy",
    // Migration 486: the restatement links written between a public claim and a
    // group's claim; written only by the `edges` AFTER triggers' definer, and
    // the application role holds no privilege on it.
    "public_restatement_log",
    "refresh_tokens",
    // Migration 141: written only through `epigraph_access_token_revoke`.
    "revoked_access_tokens",
    // Migration 148: the system-agent registry, written only by a maintenance
    // session (its definer or a guarded direct INSERT). It has a writer, so it
    // is not in NO_WRITE; its INSERT and column-level grants are pinned in
    // `schema_contract.rs::migration_148_system_agent_registry_keeps_owner_grants_and_acl`.
    "system_agents",
    "tenancy_backfill_progress",
    "tenancy_exempt",
    "tenancy_transcription_log",
    "tenancy_undeclared_writes",
];

/// Migration 118 section 6's writer-less tables: nothing in any repository that
/// shares the database writes them, so the application role holds no write at
/// all on them, INSERT included. The ratchet checks INSERT and UPDATE with
/// `has_any_column_privilege`, so a column-level re-grant fails it as well as a
/// table-level one.
const NO_WRITE: &[&str] = &[
    "agent_capabilities",
    // Migration 239: written only by the identity registration, the
    // maintenance-owned rotation and status definers, and maintenance
    // sessions; the application role holds SELECT only (118 took UPDATE and
    // DELETE, 239 INSERT).
    "agent_keys",
    // Migration 149: written only through maintenance definers; the
    // application role holds SELECT only.
    "author_binding_clients",
    // Migration 431: written only through maintenance definers; the
    // application role holds no privilege at all.
    "team_authority_readers",
    "authorization_votes",
    "authorizers",
    // Migration 345: belief-propagation messages, written only on a
    // maintenance connection (`FactorRepository::upsert_bp_message` /
    // `clear_bp_messages`, the match-candidate retirement); the application
    // role holds SELECT only. It had no row security, so an application write
    // steered propagation over any claims. (`factors` left the allowlist at
    // 217 and holds no application write since 345 either.)
    "bp_messages",
    "entity_merge_candidates",
    "experiment_entities",
    // Migration 165: written only through maintenance definers; the
    // application role holds SELECT only (and row security shows it nothing).
    "group_role_bindings",
    // Migration 250: written only by the masses-write trigger definer; the
    // application role holds no privilege at all, SELECT included.
    "mass_function_masses_writes",
    // Migration 194: written only by the maintenance purge definer; the
    // application role holds no privilege at all, SELECT included.
    "mass_function_purge_grants",
    // Migration 213: written only through its definer; the application role
    // holds SELECT only.
    "oauth_assertion_nonces",
    // Migration 416: the SQL mirror of the Rust relation registry, written
    // only by migration; the application role holds SELECT only.
    "relation_registry",
    // 118; maintenance-only since 537 (row security shows the application none).
    "source_artifacts",
    // Migration 485: its routes are deleted and nothing else writes it; the
    // application role holds SELECT only (and row security shows it nothing).
    "tasks",
];

/// A pool whose connections are `SET SESSION AUTHORIZATION <role>` (a
/// test-local literal).
async fn role_pool(pool: &PgPool, role: &'static str) -> PgPool {
    use sqlx::Executor;
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("role pool")
}

/// A pool acting as the deployed application role, with no tenancy GUCs.
async fn app_pool(pool: &PgPool, max: u32) -> PgPool {
    use sqlx::Executor;
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(max)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_app")
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app pool")
}

/// A pool acting as `epigraph_app` stamped as `principal`.
async fn app_pool_as(pool: &PgPool, principal: Uuid) -> PgPool {
    use sqlx::Executor;
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_app")
                    .await?;
                sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
                    .bind(principal.to_string())
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app pool as principal")
}

fn sqlstate<T: std::fmt::Debug>(r: Result<T, sqlx::Error>) -> Option<String> {
    match r {
        Ok(v) => panic!("expected a database error, got Ok({v:?})"),
        Err(e) => e
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string())),
    }
}

fn db_err_code(e: &epigraph_db::DbError) -> Option<String> {
    match e {
        epigraph_db::DbError::QueryFailed { source } => source
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string())),
        _ => None,
    }
}

/// `has_any_column_privilege`: a column-level UPDATE grant (537, 538) counts as one.
async fn violating_tables(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relrowsecurity \
            AND (has_any_column_privilege('epigraph_app', c.oid, 'UPDATE') \
                 OR has_table_privilege('epigraph_app', c.oid, 'DELETE'))",
    )
    .fetch_all(pool)
    .await
    .expect("catalog read")
    .into_iter()
    .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_rowless_table_is_app_writable_unless_allowlisted(pool: PgPool) {
    let violating = violating_tables(&pool).await;
    let allowed: BTreeSet<String> = ALLOWLIST.iter().map(|(t, _)| (*t).to_string()).collect();
    assert_eq!(allowed.len(), ALLOWLIST.len(), "duplicate allowlist entry");
    for (t, reason) in ALLOWLIST {
        assert!(!reason.trim().is_empty(), "{t} has no justification");
        assert!(
            !CLOSED.contains(t),
            "{t} is a credential/ledger table and cannot be allowlisted"
        );
    }

    let unlisted: Vec<_> = violating.difference(&allowed).collect();
    assert!(
        unlisted.is_empty(),
        "these tables have no row security and grant epigraph_app UPDATE or DELETE, and are \
         not on the allowlist: {unlisted:?}. Revoke the privilege, move the write into an \
         audited definer, enable RLS, or add a justified allowlist entry."
    );
    let stale: Vec<_> = allowed.difference(&violating).collect();
    assert!(
        stale.is_empty(),
        "these allowlist entries no longer violate (RLS enabled or privilege revoked): \
         {stale:?}. Remove them so the list only shrinks."
    );

    // The writer-less tables: no write of any kind, whether or not the table
    // has row security, and whether the grant is table- or column-level.
    for t in NO_WRITE {
        assert!(
            !ALLOWLIST.iter().any(|(a, _)| a == t),
            "{t} has no writer and cannot be allowlisted"
        );
        let writable: Vec<String> = sqlx::query_scalar(
            "SELECT p FROM unnest(ARRAY['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) AS p \
              WHERE CASE WHEN p IN ('INSERT', 'UPDATE') \
                         THEN has_any_column_privilege('epigraph_app', $1::regclass, p) \
                         ELSE has_table_privilege('epigraph_app', $1::regclass, p) END",
        )
        .bind(format!("public.{t}"))
        .fetch_all(&pool)
        .await
        .expect("privilege read");
        assert!(
            writable.is_empty(),
            "{t} has no writer, but epigraph_app holds {writable:?} on it (table- or \
             column-level). Revoke it, or name the writer and move the table out of NO_WRITE."
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn credential_and_ledger_tables_refuse_direct_app_writes(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    for t in CLOSED {
        let upd = sqlx::query(&format!(
            "UPDATE public.{t} SET {col} = {col}",
            col = first_column(&pool, t).await
        ))
        .execute(&app)
        .await;
        assert_eq!(
            sqlstate(upd).as_deref(),
            Some("42501"),
            "UPDATE {t} as epigraph_app"
        );
        let del = sqlx::query(&format!("DELETE FROM public.{t}"))
            .execute(&app)
            .await;
        assert_eq!(
            sqlstate(del).as_deref(),
            Some("42501"),
            "DELETE {t} as epigraph_app"
        );
    }
    // The ledgers refuse INSERT too: nothing on the application role appends
    // to the migration ledger or the tenancy bookkeeping.
    let ins = sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (999999, 'forged', true, '\\x00', 0)",
    )
    .execute(&app)
    .await;
    assert_eq!(
        sqlstate(ins).as_deref(),
        Some("42501"),
        "INSERT _sqlx_migrations"
    );
    // `SELECT ... FOR UPDATE` needs the UPDATE privilege: the lock the mint
    // path takes now comes from the definer.
    let lock = sqlx::query("SELECT id FROM oauth_clients FOR UPDATE")
        .execute(&app)
        .await;
    assert_eq!(
        sqlstate(lock).as_deref(),
        Some("42501"),
        "FOR UPDATE oauth_clients"
    );

    // The application still READS the migration ledger (the head check).
    let head: Option<i64> = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&app)
        .await
        .expect("the application role reads _sqlx_migrations");
    assert!(head.unwrap_or(0) >= 118);

    // The maintenance role cannot rewrite the ledger either.
    for privilege in ["INSERT", "UPDATE", "DELETE"] {
        let held: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('epigraph_maintenance', 'public._sqlx_migrations', $1)",
        )
        .bind(privilege)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !held,
            "epigraph_maintenance holds {privilege} on _sqlx_migrations"
        );
    }
}

async fn first_column(pool: &PgPool, table: &str) -> String {
    sqlx::query_scalar(
        "SELECT attname::text FROM pg_attribute WHERE attrelid = ('public.' || $1)::regclass \
           AND attnum = 1",
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .expect("first column")
}

#[sqlx::test(migrations = "../../migrations")]
async fn agents_identity_columns_are_not_app_updatable(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "w11-agent").await;
    let app = app_pool_as(&pool, agent).await;
    for col in [
        "id",
        "public_key",
        "key_kind",
        "agent_type",
        "role",
        "state",
        "metadata",
        // Where the agent's future claims land when a write names no
        // visibility (206, 209): written only through the audited definers
        // `epigraph_set_default_group` / `epigraph_set_agent_default_group`.
        "default_group_id",
        "default_private",
        // Whether a human principal's name is shown to everyone (310): written
        // only through the audited self-service definer
        // `epigraph_set_profile_visibility`, never by a column grant.
        "profile_visibility",
        // When that human consented to a public profile (320, operator
        // ruling C11): stamped and cleared by the same definer only.
        "profile_public_consented_at",
    ] {
        let r = sqlx::query(&format!("UPDATE agents SET {col} = {col} WHERE id = $1"))
            .bind(agent)
            .execute(&app)
            .await;
        assert_eq!(
            sqlstate(r).as_deref(),
            Some("42501"),
            "agents.{col} as its own agent"
        );
    }
    let r = sqlx::query("DELETE FROM agents WHERE id = $1")
        .bind(agent)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "DELETE agents");

    // The profile columns the live paths write still work, on the own row.
    let n = sqlx::query(
        "UPDATE agents SET display_name = 'w11', labels = '{a}', properties = properties, \
                orcid = NULL, ror_id = NULL, updated_at = now() \
          WHERE id = $1",
    )
    .bind(agent)
    .execute(&app)
    .await
    .expect("profile update as the agent itself")
    .rows_affected();
    assert_eq!(n, 1);
    AgentRepository::set_llm_properties(&app, agent, "model-x", "hash-y")
        .await
        .expect("set_llm_properties on the application role");
}

async fn seed_client(pool: &PgPool, status: &str) -> Uuid {
    OAuthClientRepository::create(
        pool,
        &format!("w11_{}", Uuid::new_v4().simple()),
        None,
        "w11 client",
        "human",
        &["claims:read".to_string()],
        &["claims:read".to_string()],
        status,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("seed client")
}

fn h(tag: &str) -> Vec<u8> {
    blake3::hash(format!("{tag}-{}", Uuid::new_v4()).as_bytes())
        .as_bytes()
        .to_vec()
}

async fn live_in_family(pool: &PgPool, token_hash: &[u8]) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM refresh_tokens t \
          WHERE COALESCE(t.family_id, t.id) = (SELECT COALESCE(family_id, id) \
                                                 FROM refresh_tokens WHERE token_hash = $1) \
            AND t.revoked_at IS NULL",
    )
    .bind(token_hash)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn reuse_events(pool: &PgPool, client: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'oauth.refresh_token_reuse' \
            AND details->>'client_id' = $1::text",
    )
    .bind(client)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Move a rotated token's `revoked_at` `secs` seconds into the past (on the
/// superuser pool), so a test can stand on either side of the grace window
/// without sleeping.
async fn backdate_rotation(pool: &PgPool, token_hash: &[u8], secs: i32) {
    let n = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = now() - make_interval(secs => $2) \
          WHERE token_hash = $1 AND revoked_reason = 'rotated'",
    )
    .bind(token_hash)
    .bind(f64::from(secs))
    .execute(pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 1, "backdate a rotated token");
}

async fn grace_events(pool: &PgPool, client: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'oauth.refresh_token_grace' \
            AND details->>'client_id' = $1::text",
    )
    .bind(client)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The grace window's boundary, on both definers. A token re-presented 29 s
/// after its own rotation is refused and its family stays live; at 31 s it is
/// reuse and the family is revoked. (The 1 s case is the chain test above and
/// the concurrent race below.)
///
/// Verified to fail, each mutant of `epigraph_refresh_token_on_reuse` applied
/// alone and restored: the window at 0 s (fails the 29 s arm), at 3600 s
/// (fails the 31 s arm), `>` turned into `<` (fails the 29 s arm), and the
/// time predicate removed (fails the 31 s arm).
#[sqlx::test(migrations = "../../migrations")]
async fn the_grace_window_is_thirty_seconds_from_the_tokens_own_rotation(pool: PgPool) {
    let client = seed_client(&pool, "active").await;
    let app = app_pool(&pool, 2).await;
    let scopes = vec!["claims:read".to_string()];
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);

    for via_rotate in [false, true] {
        // 29 s: grace. The successor stays live, no reuse event.
        let (a0, a1) = (h("a0"), h("a1"));
        RefreshTokenRepository::create(&app, &a0, client, &scopes, exp)
            .await
            .unwrap();
        assert!(matches!(
            RefreshTokenRepository::rotate(&app, &a0, &a1, exp)
                .await
                .unwrap(),
            RefreshRotateOutcome::Rotated { .. }
        ));
        backdate_rotation(&pool, &a0, 29).await;
        let before = grace_events(&pool, client).await;
        let reuse_at_start = reuse_events(&pool, client).await;
        if via_rotate {
            assert_eq!(
                RefreshTokenRepository::rotate(&app, &a0, &h("a2"), exp)
                    .await
                    .unwrap(),
                RefreshRotateOutcome::Grace,
                "29 s after rotation, via rotate"
            );
        } else {
            assert_eq!(
                RefreshTokenRepository::check(&app, &a0).await.unwrap(),
                RefreshCheck::Grace,
                "29 s after rotation, via check"
            );
        }
        assert_eq!(
            live_in_family(&pool, &a1).await,
            1,
            "grace keeps the family"
        );
        assert_eq!(
            reuse_events(&pool, client).await,
            reuse_at_start,
            "grace writes no reuse event"
        );
        assert_eq!(grace_events(&pool, client).await, before + 1);

        // 31 s: reuse. The family is revoked and the event written.
        let (b0, b1) = (h("b0"), h("b1"));
        RefreshTokenRepository::create(&app, &b0, client, &scopes, exp)
            .await
            .unwrap();
        assert!(matches!(
            RefreshTokenRepository::rotate(&app, &b0, &b1, exp)
                .await
                .unwrap(),
            RefreshRotateOutcome::Rotated { .. }
        ));
        backdate_rotation(&pool, &b0, 31).await;
        let reuse_before = reuse_events(&pool, client).await;
        if via_rotate {
            assert_eq!(
                RefreshTokenRepository::rotate(&app, &b0, &h("b2"), exp)
                    .await
                    .unwrap(),
                RefreshRotateOutcome::Reuse,
                "31 s after rotation, via rotate"
            );
        } else {
            assert_eq!(
                RefreshTokenRepository::check(&app, &b0).await.unwrap(),
                RefreshCheck::Reuse,
                "31 s after rotation, via check"
            );
        }
        assert_eq!(
            live_in_family(&pool, &b1).await,
            0,
            "reuse revokes the family"
        );
        assert_eq!(reuse_events(&pool, client).await, reuse_before + 1);
        // The family revoked above stays revoked.
        assert_eq!(
            RefreshTokenRepository::check(&app, &b1).await.unwrap(),
            RefreshCheck::Invalid
        );
    }
}

/// The rotation derives the successor's authority from the presented token's
/// scopes narrowed to the client's grant (migration 140), never from the
/// caller's request, and the application role cannot read the hashes that name
/// a chain.
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_caps_expiry_and_derives_scopes_and_token_hash_is_unreadable(pool: PgPool) {
    let client = seed_client(&pool, "active").await; // human, granted {claims:read}
    let app = app_pool(&pool, 2).await;
    let wide = vec!["claims:read".to_string(), "claims:admin".to_string()];
    let t0 = h("cap0");
    RefreshTokenRepository::create(
        &app,
        &t0,
        client,
        &wide,
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    let t1 = h("cap1");
    let century = chrono::Utc::now() + chrono::Duration::days(36_500);
    assert!(matches!(
        RefreshTokenRepository::rotate(&app, &t0, &t1, century)
            .await
            .unwrap(),
        RefreshRotateOutcome::Rotated { .. }
    ));
    let (scopes, capped): (Vec<String>, bool) = sqlx::query_as(
        "SELECT scopes, expires_at <= now() + interval '30 days' + interval '1 minute' \
           FROM refresh_tokens WHERE token_hash = $1",
    )
    .bind(&t1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(capped, "a 100-year successor is capped at the human TTL");
    assert_eq!(
        scopes,
        vec!["claims:read"],
        "the successor carries the presented scopes narrowed to the client's grant; \
         claims:admin was never granted"
    );
    // A shorter expiry than the TTL is kept (the caller may shorten).
    let t2 = h("cap2");
    let soon = chrono::Utc::now() + chrono::Duration::minutes(10);
    RefreshTokenRepository::rotate(&app, &t1, &t2, soon)
        .await
        .unwrap();
    let short: bool = sqlx::query_scalar(
        "SELECT expires_at <= now() + interval '11 minutes' FROM refresh_tokens \
          WHERE token_hash = $1",
    )
    .bind(&t2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(short, "a caller-shortened expiry is kept");

    // token_hash is not readable on the application role; the rest is.
    let r = sqlx::query("SELECT token_hash FROM refresh_tokens")
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "SELECT token_hash");
    let r = sqlx::query("SELECT * FROM refresh_tokens")
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "SELECT *");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(id) FROM refresh_tokens WHERE client_id = $1 AND revoked_at IS NULL",
    )
    .bind(client)
    .fetch_one(&app)
    .await
    .expect("the other columns stay readable");
    assert_eq!(n, 1);

    // /oauth/revoke goes by hash through the definer; idempotent.
    assert!(RefreshTokenRepository::revoke_by_hash(&app, &t2)
        .await
        .unwrap());
    assert!(!RefreshTokenRepository::revoke_by_hash(&app, &t2)
        .await
        .unwrap());
    assert!(!RefreshTokenRepository::revoke_by_hash(&app, &h("unknown"))
        .await
        .unwrap());
    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoked_reason FROM refresh_tokens WHERE token_hash = $1")
            .bind(&t2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("revoked"));
}

/// Migration 140: the successor's scopes are the PRESENTED token's scopes
/// narrowed to the client's current grant, never the client's whole grant. A
/// consent narrowed to `claims:read` by a client that is granted
/// `claims:write` too must stay `claims:read` through every rotation (RFC 6749
/// section 6: a refresh MUST NOT include any scope not originally granted).
/// Under 118's body the successor took `granted_scopes`, so the first rotation
/// widened the chain to `{claims:read,claims:write}`.
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_successor_inherits_the_presented_tokens_scopes_not_the_clients_grant(
    pool: PgPool,
) {
    let read = "claims:read".to_string();
    let write = "claims:write".to_string();
    let client = OAuthClientRepository::create(
        &pool,
        &format!("w11_{}", Uuid::new_v4().simple()),
        None,
        "u002 narrowed consent",
        "human",
        &[read.clone(), write.clone()],
        &[read.clone(), write.clone()],
        "active",
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("seed client granted read+write");
    let app = app_pool(&pool, 2).await;
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);
    let scopes_of = |hash: Vec<u8>| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Vec<String>>(
                "SELECT scopes FROM refresh_tokens WHERE token_hash = $1",
            )
            .bind(hash)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let t0 = h("narrow0");
    RefreshTokenRepository::create(&app, &t0, client, std::slice::from_ref(&read), exp)
        .await
        .unwrap();
    let t1 = h("narrow1");
    assert!(matches!(
        RefreshTokenRepository::rotate(&app, &t0, &t1, exp)
            .await
            .unwrap(),
        RefreshRotateOutcome::Rotated { .. }
    ));
    assert_eq!(
        scopes_of(t1.clone()).await,
        vec![read.clone()],
        "the successor keeps the presented token's narrowed scopes, not the client's grant"
    );
    let t2 = h("narrow2");
    RefreshTokenRepository::rotate(&app, &t1, &t2, exp)
        .await
        .unwrap();
    assert_eq!(
        scopes_of(t2.clone()).await,
        vec![read.clone()],
        "and the second rotation does not widen it either"
    );

    // The narrowing direction still holds: a scope the client has since lost
    // is dropped from the successor (the order of what survives is pinned by
    // `rotation_successor_keeps_the_presented_tokens_scope_order`).
    let t3 = h("narrow3");
    RefreshTokenRepository::create(&app, &t3, client, &[write.clone(), read.clone()], exp)
        .await
        .unwrap();
    sqlx::query("UPDATE oauth_clients SET granted_scopes = $2 WHERE id = $1")
        .bind(client)
        .bind(std::slice::from_ref(&read))
        .execute(&pool)
        .await
        .unwrap();
    let t4 = h("narrow4");
    RefreshTokenRepository::rotate(&app, &t3, &t4, exp)
        .await
        .unwrap();
    assert_eq!(
        scopes_of(t4).await,
        vec![read],
        "a revoked grant leaves the chain at its next rotation"
    );
}

/// Migration 140 walks the PRESENTED token's scopes `WITH ORDINALITY`, so the
/// successor keeps their order, not `granted_scopes`' order. A definer that
/// unnested `granted_scopes` filtered by the presented set would return the same
/// SET in the grant's order; with stored `[write, read]` and granted
/// `[read, write, evidence:read]` that is `[read, write]`, and 118's body
/// (the whole grant) is `[read, write, evidence:read]`.
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_successor_keeps_the_presented_tokens_scope_order(pool: PgPool) {
    let read = "claims:read".to_string();
    let write = "claims:write".to_string();
    let evidence = "evidence:read".to_string();
    let granted = [read.clone(), write.clone(), evidence.clone()];
    let client = OAuthClientRepository::create(
        &pool,
        &format!("w11_{}", Uuid::new_v4().simple()),
        None,
        "u002 scope order",
        "human",
        &granted,
        &granted,
        "active",
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("seed client granted read+write+evidence");
    let app = app_pool(&pool, 2).await;
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);

    let t0 = h("order0");
    RefreshTokenRepository::create(&app, &t0, client, &[write.clone(), read.clone()], exp)
        .await
        .unwrap();
    let t1 = h("order1");
    assert!(matches!(
        RefreshTokenRepository::rotate(&app, &t0, &t1, exp)
            .await
            .unwrap(),
        RefreshRotateOutcome::Rotated { .. }
    ));
    let scopes: Vec<String> =
        sqlx::query_scalar("SELECT scopes FROM refresh_tokens WHERE token_hash = $1")
            .bind(&t1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        scopes,
        vec![write, read],
        "the successor is the presented scopes in the presented order"
    );
}

/// Migration 172 (backlog 1228c284): the rotation definer's built-ins resolve
/// in `pg_catalog`, whatever `public` holds. A `public.unnest(text[])` is an
/// EXACT argument-type match, so PostgreSQL picks it over
/// `pg_catalog.unnest(anyarray)` wherever `public` sits in the path; under
/// 140's `search_path = pg_catalog, public` and unqualified call the body ran
/// it, and the successor took the scopes it returned instead of the presented
/// token's. The overload is created AFTER the fixtures are seeded, on the
/// superuser connection (CREATE on `public` is what the hazard presupposes),
/// so nothing but the rotation can reach it.
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_ignores_a_public_overload_of_the_builtins_it_calls(pool: PgPool) {
    let read = "claims:read".to_string();
    let write = "claims:write".to_string();
    let client = OAuthClientRepository::create(
        &pool,
        &format!("w11_{}", Uuid::new_v4().simple()),
        None,
        "1228c284 public overload",
        "human",
        &[read.clone(), write.clone()],
        &[read.clone(), write.clone()],
        "active",
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("seed client granted read+write");
    let app = app_pool(&pool, 2).await;
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);
    let t0 = h("overload0");
    RefreshTokenRepository::create(&app, &t0, client, std::slice::from_ref(&read), exp)
        .await
        .unwrap();

    // Returns a scope the client holds but the presented token does not.
    sqlx::query(
        "CREATE FUNCTION public.unnest(text[]) RETURNS SETOF text \
         LANGUAGE sql AS $$ SELECT 'claims:write'::text $$",
    )
    .execute(&pool)
    .await
    .expect("create the public overload");

    let t1 = h("overload1");
    assert!(matches!(
        RefreshTokenRepository::rotate(&app, &t0, &t1, exp)
            .await
            .unwrap(),
        RefreshRotateOutcome::Rotated { .. }
    ));
    let scopes: Vec<String> =
        sqlx::query_scalar("SELECT scopes FROM refresh_tokens WHERE token_hash = $1")
            .bind(&t1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        scopes,
        vec![read],
        "the successor keeps the presented scopes; a public overload of unnest must not decide \
         them"
    );
}

/// The rotation's expiry cap is the client type's refresh TTL, row by row: the
/// same table as `oauth/token.rs::refresh_token_ttl` (agent
/// 24 h, human 30 d, service 90 d). A 100-year successor must land in a
/// two-sided band around each TTL, so a shortened cap fails as well as a
/// lengthened one. `oauth_clients_client_type_check` admits only these three
/// types, so the definer's `ELSE` arm is reached by `agent` alone, and the
/// agent row is what pins it.
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_caps_each_client_types_successor_at_its_refresh_ttl(pool: PgPool) {
    let human = seed_client(&pool, "active").await;
    let insert = |client_type: &'static str, owner: Option<Uuid>| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                     granted_scopes, status, owner_id, legal_entity_name, legal_contact_email) \
                 VALUES ($1, 'w11 ttl', $2, '{claims:read}', '{claims:read}', 'active', $3, \
                         'W11 Ltd', 'w11@example.invalid') RETURNING id",
            )
            .bind(format!("w11_{}", Uuid::new_v4().simple()))
            .bind(client_type)
            .bind(owner)
            .fetch_one(&pool)
            .await
            .expect("seed client")
        }
    };
    let agent = insert("agent", Some(human)).await;
    let service = insert("service", None).await;

    let app = app_pool(&pool, 2).await;
    let century = chrono::Utc::now() + chrono::Duration::days(36_500);
    for (client, client_type, ttl) in [
        (agent, "agent", "24 hours"),
        (human, "human", "30 days"),
        (service, "service", "90 days"),
    ] {
        let t0 = h(&format!("ttl0-{client_type}"));
        RefreshTokenRepository::create(
            &app,
            &t0,
            client,
            &["claims:read".to_string()],
            chrono::Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();
        let t1 = h(&format!("ttl1-{client_type}"));
        assert!(
            matches!(
                RefreshTokenRepository::rotate(&app, &t0, &t1, century)
                    .await
                    .unwrap(),
                RefreshRotateOutcome::Rotated { .. }
            ),
            "{client_type} rotation"
        );
        let in_band: bool = sqlx::query_scalar(
            "SELECT expires_at BETWEEN now() + $2::interval - interval '1 minute' \
                                   AND now() + $2::interval + interval '1 minute' \
               FROM refresh_tokens WHERE token_hash = $1",
        )
        .bind(&t1)
        .bind(ttl)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            in_band,
            "a 100-year {client_type} successor is capped at exactly {ttl}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn refresh_rotation_chains_a_family_and_reuse_revokes_it(pool: PgPool) {
    let client = seed_client(&pool, "active").await;
    let app = app_pool(&pool, 2).await;
    let scopes = vec!["claims:read".to_string()];
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);

    // Minted on the application role (INSERT is kept).
    let t0 = h("t0");
    RefreshTokenRepository::create(&app, &t0, client, &scopes, exp)
        .await
        .expect("mint on the application role");
    let RefreshCheck::Valid { client_id, .. } =
        RefreshTokenRepository::check(&app, &t0).await.unwrap()
    else {
        panic!("a fresh token is valid");
    };
    assert_eq!(client_id, client);
    assert_eq!(
        live_in_family(&pool, &t0).await,
        1,
        "check has no side effect"
    );

    let t1 = h("t1");
    assert!(matches!(
        RefreshTokenRepository::rotate(&app, &t0, &t1, exp)
            .await
            .unwrap(),
        RefreshRotateOutcome::Rotated { .. }
    ));
    let t2 = h("t2");
    assert!(matches!(
        RefreshTokenRepository::rotate(&app, &t1, &t2, exp)
            .await
            .unwrap(),
        RefreshRotateOutcome::Rotated { .. }
    ));
    let family: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT revoked_reason FROM refresh_tokens WHERE client_id = $1 ORDER BY created_at, id",
    )
    .bind(client)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        family
            .iter()
            .filter(|r| r.as_deref() == Some("rotated"))
            .count(),
        2
    );
    assert_eq!(
        live_in_family(&pool, &t2).await,
        1,
        "exactly the newest is live"
    );
    let families: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT COALESCE(family_id, id)) FROM refresh_tokens WHERE client_id = $1",
    )
    .bind(client)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(families, 1, "rotation keeps one family");

    // Presented again straight after its own rotation, t0 is inside the grace
    // window: refused, nothing revoked, no reuse event.
    assert_eq!(
        RefreshTokenRepository::check(&app, &t0).await.unwrap(),
        RefreshCheck::Grace
    );
    assert_eq!(
        live_in_family(&pool, &t2).await,
        1,
        "grace leaves the family live"
    );
    assert_eq!(reuse_events(&pool, client).await, 0);

    // Past the window, presenting the spent t0 again is reuse: the live t2
    // dies with it, and a security event records it.
    backdate_rotation(&pool, &t0, 31).await;
    backdate_rotation(&pool, &t1, 31).await;
    assert_eq!(
        RefreshTokenRepository::check(&app, &t0).await.unwrap(),
        RefreshCheck::Reuse
    );
    assert_eq!(
        live_in_family(&pool, &t2).await,
        0,
        "reuse revokes the family"
    );
    assert_eq!(reuse_events(&pool, client).await, 1);
    // The same through rotate (a replay straight at the rotation).
    let t3 = h("t3");
    assert_eq!(
        RefreshTokenRepository::rotate(&app, &t1, &t3, exp)
            .await
            .unwrap(),
        RefreshRotateOutcome::Reuse
    );
    let t3_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE token_hash = $1")
            .bind(&t3)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(t3_rows, 0, "a refused rotation mints nothing");
    assert_eq!(reuse_events(&pool, client).await, 2);
    assert_eq!(
        RefreshTokenRepository::check(&app, &t2).await.unwrap(),
        RefreshCheck::Invalid,
        "a token revoked BY the reuse detector is not itself a rotation to detect"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_denied_revoked_or_expired_token_is_invalid_not_reuse(pool: PgPool) {
    let client = seed_client(&pool, "active").await;
    let app = app_pool(&pool, 2).await;
    let scopes = vec!["claims:read".to_string()];
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);

    for reason in [RefreshRevokeReason::Denied, RefreshRevokeReason::Revoked] {
        let t = h("burn");
        let id = RefreshTokenRepository::create(&app, &t, client, &scopes, exp)
            .await
            .unwrap();
        assert!(RefreshTokenRepository::revoke(&app, id, reason)
            .await
            .unwrap());
        assert!(
            !RefreshTokenRepository::revoke(&app, id, reason)
                .await
                .unwrap(),
            "a second revoke touches nothing"
        );
        assert_eq!(
            RefreshTokenRepository::check(&app, &t).await.unwrap(),
            RefreshCheck::Invalid
        );
        assert_eq!(
            RefreshTokenRepository::rotate(&app, &t, &h("n"), exp)
                .await
                .unwrap(),
            RefreshRotateOutcome::Invalid
        );
    }
    let expired = h("expired");
    RefreshTokenRepository::create(
        &pool,
        &expired,
        client,
        &scopes,
        chrono::Utc::now() - chrono::Duration::minutes(1),
    )
    .await
    .unwrap();
    assert_eq!(
        RefreshTokenRepository::check(&app, &expired).await.unwrap(),
        RefreshCheck::Invalid
    );
    assert_eq!(
        reuse_events(&pool, client).await,
        0,
        "no reuse was presented"
    );

    // The definer refuses the detector's own reasons.
    let t = h("forge");
    let id = RefreshTokenRepository::create(&app, &t, client, &scopes, exp)
        .await
        .unwrap();
    let forged = sqlx::query("SELECT public.epigraph_refresh_token_revoke($1, 'rotated')")
        .bind(id)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(forged).as_deref(), Some("22023"));

    // revoke_all_for_client revokes every not-yet-revoked row of the client
    // (the forge token and the expired one), and nothing twice.
    let n = RefreshTokenRepository::revoke_all_for_client(&app, client)
        .await
        .unwrap();
    assert_eq!(n, 2);
    let n = RefreshTokenRepository::revoke_all_for_client(&app, client)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_rotations_of_one_token_admit_exactly_one(pool: PgPool) {
    const N: usize = 8;
    let client = seed_client(&pool, "active").await;
    let app = app_pool(&pool, N as u32).await;
    let scopes = vec!["claims:read".to_string()];
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);
    let t0 = h("shared");
    RefreshTokenRepository::create(&app, &t0, client, &scopes, exp)
        .await
        .unwrap();

    // Open all N connections first, so the rotations below race on the row and
    // not on connection setup (which would serialize them and let a
    // check-then-update rotation pass).
    let mut warm = Vec::new();
    for _ in 0..N {
        warm.push(app.acquire().await.expect("warm connection"));
    }
    drop(warm);

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(N));
    let mut handles = Vec::new();
    for i in 0..N {
        let (app, t0, barrier) = (app.clone(), t0.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            let next = h(&format!("next{i}"));
            barrier.wait().await;
            RefreshTokenRepository::rotate(&app, &t0, &next, exp)
                .await
                .expect("rotate")
        }));
    }
    let mut outcomes = Vec::new();
    for handle in handles {
        outcomes.push(handle.await.unwrap());
    }
    let rotated = outcomes
        .iter()
        .filter(|o| matches!(o, RefreshRotateOutcome::Rotated { .. }))
        .count();
    assert_eq!(
        rotated, 1,
        "exactly one rotation may claim the token: {outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == RefreshRotateOutcome::Grace)
            .count(),
        N - 1,
        "every other presenter found it spent by a rotation inside the grace window: \
         {outcomes:?}"
    );
    // A benign race does not end the chain: the winner's successor stays live
    // and no reuse event is written.
    let minted: i64 =
        sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE client_id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(minted, 2, "one successor, not one per presenter");
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM refresh_tokens WHERE client_id = $1 AND revoked_at IS NULL",
    )
    .bind(client)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live, 1, "the winner's successor survives the race");
    assert_eq!(reuse_events(&pool, client).await, 0, "a race is not reuse");
}

#[sqlx::test(migrations = "../../migrations")]
async fn authorization_codes_and_consent_sessions_are_single_use_on_the_app_role(pool: PgPool) {
    let client = seed_client(&pool, "active").await;
    let app = app_pool(&pool, 2).await;
    let code = h("code");
    AuthorizationCodeRepository::create(
        &app,
        &code,
        "w11-code-client",
        client,
        "https://claude.ai/api/mcp/auth_callback",
        "challenge",
        &["claims:read".to_string()],
        None,
        chrono::Utc::now() + chrono::Duration::minutes(5),
    )
    .await
    .expect("create code on the application role");
    let first = AuthorizationCodeRepository::consume(&app, &code)
        .await
        .unwrap();
    assert_eq!(first.expect("first consume").oauth_client_id, client);
    assert!(
        AuthorizationCodeRepository::consume(&app, &code)
            .await
            .unwrap()
            .is_none(),
        "a code is single use"
    );

    let state = format!("w11-state-{}", Uuid::new_v4().simple());
    AuthorizeSessionRepository::create(
        &app,
        &state,
        "w11-code-client",
        "https://claude.ai/api/mcp/auth_callback",
        "challenge",
        Some("claims:read"),
        None,
        "google-verifier",
        chrono::Utc::now() + chrono::Duration::minutes(5),
    )
    .await
    .expect("create session on the application role");
    let consent = format!("w11-consent-{}", Uuid::new_v4().simple());
    let moved = AuthorizeSessionRepository::transition_to_consent(
        &app,
        &state,
        &consent,
        client,
        &["claims:read".to_string()],
    )
    .await
    .unwrap()
    .expect("transition");
    assert_eq!(moved.resolved_oauth_client_id, Some(client));
    assert!(
        AuthorizeSessionRepository::transition_to_consent(&app, &state, "again", client, &[])
            .await
            .unwrap()
            .is_none()
    );
    assert!(AuthorizeSessionRepository::take(&app, &consent)
        .await
        .unwrap()
        .is_some());
    assert!(
        AuthorizeSessionRepository::take(&app, &consent)
            .await
            .unwrap()
            .is_none(),
        "a consent ticket is single use"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn oauth_client_link_is_write_once_and_approval_is_audited(pool: PgPool) {
    let client = seed_client(&pool, "pending").await;
    let (a1, _) = fixture::seed_agent_with_group(&pool, "w11-link-1").await;
    let (a2, _) = fixture::seed_agent_with_group(&pool, "w11-link-2").await;
    let app = app_pool(&pool, 2).await;

    let mut conn = app.acquire().await.unwrap();
    assert!(OAuthClientRepository::set_agent_id(&mut conn, client, a1)
        .await
        .unwrap());
    assert!(
        !OAuthClientRepository::set_agent_id(&mut conn, client, a2)
            .await
            .unwrap(),
        "a linked client is never re-bound"
    );
    let e = OAuthClientRepository::set_agent_id(
        &mut conn,
        seed_client(&pool, "active").await,
        Uuid::new_v4(),
    )
    .await
    .expect_err("an agent that does not exist");
    assert_eq!(db_err_code(&e).as_deref(), Some("23503"));
    drop(conn);
    let linked: Option<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM oauth_clients WHERE id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(linked, Some(a1));

    // Migration 188: the approval is a maintenance act (the application role
    // may not EXECUTE the definer; see
    // `the_app_role_cannot_approve_an_oauth_client`).
    let approver = seed_client(&pool, "active").await;
    let maint = role_pool(&pool, "epigraph_maintenance").await;
    OAuthClientRepository::approve(
        &maint,
        client,
        &["claims:read".into(), "claims:write".into()],
        approver,
        None,
    )
    .await
    .expect("approve on the maintenance role");
    let (status, scopes): (String, Vec<String>) =
        sqlx::query_as("SELECT status, granted_scopes FROM oauth_clients WHERE id = $1")
            .bind(client)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "active");
    assert_eq!(scopes, vec!["claims:read", "claims:write"]);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'oauth.client_approved' \
            AND details->>'oauth_client_id' = $1::text AND details->>'approved_by' = $2::text",
    )
    .bind(client)
    .bind(approver)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 1, "an approval leaves an audit row");
}

/// Migration 188 (backlog ca3968f6): the application role may not EXECUTE
/// `epigraph_oauth_client_approve`, so an application session cannot activate
/// a pending client with a scope set of its choosing (here `claims:admin`, an
/// admin-only scope the definer itself never filters). The client stays
/// `pending` with nothing granted and no `oauth.client_approved` row is
/// written. The maintenance role (the definer's owner) still approves, audited.
///
/// Fails on 187 and earlier: 118's GRANT EXECUTE lets the application session
/// activate the client with `claims:admin`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_approve_an_oauth_client(pool: PgPool) {
    let state_of = |client: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, Vec<String>, i64)>(
                "SELECT c.status, c.granted_scopes, \
                        (SELECT count(*) FROM security_events e \
                          WHERE e.event_type = 'oauth.client_approved' \
                            AND e.details->>'oauth_client_id' = c.id::text) \
                   FROM oauth_clients c WHERE c.id = $1",
            )
            .bind(client)
            .fetch_one(&pool)
            .await
            .expect("client row")
        }
    };

    let pending = seed_client(&pool, "pending").await;
    let app = app_pool(&pool, 2).await;
    let r = sqlx::query_scalar::<_, bool>(
        "SELECT public.epigraph_oauth_client_approve($1, ARRAY['claims:admin'], NULL)",
    )
    .bind(pending)
    .fetch_one(&app)
    .await;
    assert_eq!(
        sqlstate(r).as_deref(),
        Some("42501"),
        "the application role approved a client"
    );
    let e = OAuthClientRepository::approve(&app, pending, &["claims:admin".into()], pending, None)
        .await
        .expect_err("the repository approval on the application role");
    assert_eq!(db_err_code(&e).as_deref(), Some("42501"));
    assert_eq!(
        state_of(pending).await,
        ("pending".to_string(), vec!["claims:read".to_string()], 0),
        "a refused approval leaves the client pending, its grant unchanged and unaudited"
    );

    // Catalog: 188 took EXECUTE on the approve definer from the application
    // role, and ONLY that one: 118's other application-executable OAuth and
    // agent-key definers (the mint, refresh, consent and key-status paths)
    // stay EXECUTE-able.
    let app_exec: bool = sqlx::query_scalar(
        "SELECT has_function_privilege('epigraph_app', \
            'public.epigraph_oauth_client_approve(uuid, text[], uuid)'::regprocedure, 'EXECUTE')",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert!(
        !app_exec,
        "epigraph_app must not EXECUTE epigraph_oauth_client_approve"
    );
    for kept in [
        "public.epigraph_refresh_token_check(bytea)",
        "public.epigraph_refresh_token_rotate(bytea, bytea, timestamptz)",
        "public.epigraph_refresh_token_revoke(uuid, text)",
        "public.epigraph_refresh_token_revoke_by_hash(bytea)",
        "public.epigraph_refresh_token_revoke_client(uuid)",
        "public.epigraph_oauth_code_consume(bytea)",
        "public.epigraph_oauth_session_to_consent(text, text, uuid, text[])",
        "public.epigraph_oauth_session_take(text)",
        "public.epigraph_oauth_client_lock_for_link(uuid)",
        "public.epigraph_oauth_client_link_agent(uuid, uuid)",
        "public.epigraph_agent_key_set_status(uuid, text, text, uuid)",
    ] {
        let may: bool = sqlx::query_scalar(
            "SELECT has_function_privilege('epigraph_app', $1::text::regprocedure, 'EXECUTE')",
        )
        .bind(kept)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("catalog {kept}: {e}"));
        assert!(may, "epigraph_app lost EXECUTE on {kept}");
    }

    // Control: the maintenance role approves, and the approval is audited.
    let maint = role_pool(&pool, "epigraph_maintenance").await;
    OAuthClientRepository::approve(&maint, pending, &["claims:write".into()], pending, None)
        .await
        .expect("approve on the maintenance role");
    assert_eq!(
        state_of(pending).await,
        ("active".to_string(), vec!["claims:write".to_string()], 1)
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_mint_path_links_a_client_on_the_app_role(pool: PgPool) {
    let client = seed_client(&pool, "active").await;
    let app = app_pool(&pool, 2).await;
    let mut tx = app.begin().await.unwrap();
    let agent = AgentRepository::ensure_for_client(&mut tx, client)
        .await
        .expect("ensure_for_client on the application role");
    tx.commit().await.unwrap();
    let mut tx = app.begin().await.unwrap();
    let again = AgentRepository::ensure_for_client(&mut tx, client)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(agent, again, "the warm path returns the linked agent");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_key_never_leaves_revoked(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "w11-key").await;
    // Stamped as the key's own agent: since 239 the status definer moves a
    // key only for its agent or an admin
    // (`agent_keys_app_role_writes.rs::a_status_change_needs_the_keys_agent_or_an_admin`).
    let app = app_pool_as(&pool, agent).await;
    let now = chrono::Utc::now();
    let pk: Vec<u8> = Uuid::new_v4().as_bytes().repeat(2);
    // An `encryption` key: since 161 a `signing` or `identity-legacy` key is
    // attested state the application role can neither store nor move
    // (`agent_identity_lineage.rs::an_application_session_can_neither_bind_nor_move_an_attested_key`).
    // The transitions pinned here are 118's, for every key type. Seeded on
    // the harness connection: since 239 the application role inserts no key.
    let key = AgentKeyRepository::store(
        &pool,
        Uuid::new_v4(),
        epigraph_core::AgentId::from_uuid(agent),
        &pk,
        "encryption",
        "active",
        now,
        None,
        now,
    )
    .await
    .expect("store on the harness connection");
    let rotated = AgentKeyRepository::update_status(&app, key.id, "rotated", None, None)
        .await
        .expect("active -> rotated");
    assert_eq!(rotated.status, "rotated");
    let revoked =
        AgentKeyRepository::update_status(&app, key.id, "revoked", Some("lost"), Some(agent))
            .await
            .expect("rotated -> revoked");
    assert_eq!(revoked.status, "revoked");
    assert_eq!(revoked.revocation_reason.as_deref(), Some("lost"));
    for back in ["active", "rotated", "revoked"] {
        let e = AgentKeyRepository::update_status(&app, key.id, back, None, None)
            .await
            .expect_err("a revoked key stays revoked");
        assert!(
            format!("{e}").contains("AK01") || db_err_code(&e).is_some(),
            "{e}"
        );
    }
    let status: String = sqlx::query_scalar("SELECT status FROM agent_keys WHERE id = $1")
        .bind(key.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "revoked");
}

async fn seed_candidate(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "w11-match").await;
    let a = fixture::seed_public_claim(pool, agent, &format!("w11 a {}", Uuid::new_v4())).await;
    let b = fixture::seed_public_claim(pool, agent, &format!("w11 b {}", Uuid::new_v4())).await;
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let id = MatchCandidateRepo::new(pool.clone())
        .upsert(
            lo,
            hi,
            0.9,
            serde_json::json!({}),
            "pending",
            None,
            None,
            None,
        )
        .await
        .expect("seed candidate")
        .id;
    (id, lo, hi)
}

/// The stale guard's refusal: SQLSTATE 42501 AND its own `MC01` tag.
///
/// Verified to fail: with `REVOKE EXECUTE ON FUNCTION epigraph_definer_bypass()
/// FROM epigraph_app` appended to 118 (restored afterwards), the app-role
/// statements still fail with 42501, but from the helper, not the guard, and
/// this assertion names the difference.
fn assert_mc01(e: &sqlx::Error, what: &str) {
    let d = e
        .as_database_error()
        .unwrap_or_else(|| panic!("{what}: not a database error: {e}"));
    assert_eq!(
        d.code().as_deref(),
        Some("42501"),
        "{what}: {}",
        d.message()
    );
    assert!(
        d.message().contains("MC01"),
        "{what}: refused, but not by the stale guard: {}",
        d.message()
    );
}

async fn status_of(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM match_candidates WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_make_a_match_candidate_stale(pool: PgPool) {
    let (id, lo, hi) = seed_candidate(&pool).await;
    let app = app_pool(&pool, 2).await;
    let repo = MatchCandidateRepo::new(app.clone());

    // The matcher and the decide path keep working on the application role.
    repo.upsert(
        lo,
        hi,
        0.95,
        serde_json::json!({"k": 1}),
        "pending",
        None,
        Some("same"),
        None,
    )
    .await
    .expect("matcher upsert on the application role");
    repo.set_status(id, "promoted", Some(Uuid::new_v4()))
        .await
        .expect("decide on the application role");
    assert_eq!(status_of(&pool, id).await, "promoted");

    // Retirement does not, by any route. The repo's own retire refuses in
    // Rust before any statement runs (retire_conn's require_privileged: the
    // flip is administrative, so it needs a privileged session), which is a
    // repo-authored authority refusal (`DbError::Refused`, backlog 05f56dde)
    // naming the maintenance connection, not a database error.
    // The statement-level routes below never pass that check, so they are what
    // pin 118's guard: each refusal is the stale guard's own (MC01), not some
    // other 42501 on the way (a lost EXECUTE on a privilege helper, a missing
    // table grant in the cascade).
    let e = repo
        .retire(id, None)
        .await
        .expect_err("retire on the application role");
    assert!(
        matches!(
            e,
            epigraph_db::DbError::Refused {
                kind: epigraph_db::RefusalKind::Authority,
                ..
            }
        ),
        "retire: expected the repo's authority refusal, got: {e:?}"
    );
    assert!(
        e.to_string()
            .contains("runs only on a privileged (maintenance) connection"),
        "retire: refused, but not by the privileged-connection check: {e}"
    );
    let e = repo
        .set_status(id, "stale", None)
        .await
        .expect_err("set_status stale");
    assert_mc01(&e, "set_status stale");
    let e = sqlx::query("UPDATE match_candidates SET status = 'stale' WHERE id = $1")
        .bind(id)
        .execute(&app)
        .await
        .expect_err("raw UPDATE to stale");
    assert_mc01(&e, "raw UPDATE to stale");
    let (agent, _) = fixture::seed_agent_with_group(&pool, "w11-match-ins").await;
    let c = fixture::seed_public_claim(&pool, agent, &format!("w11 c {}", Uuid::new_v4())).await;
    let d = fixture::seed_public_claim(&pool, agent, &format!("w11 d {}", Uuid::new_v4())).await;
    let (lo2, hi2) = if c < d { (c, d) } else { (d, c) };
    let ins = repo
        .upsert(
            lo2,
            hi2,
            0.5,
            serde_json::json!({}),
            "stale",
            None,
            None,
            None,
        )
        .await;
    assert_mc01(&ins.expect_err("INSERT as stale"), "INSERT as stale");
    let del = sqlx::query("DELETE FROM match_candidates WHERE id = $1")
        .bind(id)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(del).as_deref(), Some("42501"), "DELETE");
    assert_eq!(status_of(&pool, id).await, "promoted", "nothing changed");

    // The MAINTENANCE role (not a superuser) retires, cascade included: 118
    // grants it the DELETEs on the derived rows the cascade removes. Then the
    // matcher's later re-touch of the now stale, decided row keeps it stale and
    // is not refused.
    let maint = role_pool(&pool, "epigraph_maintenance").await;
    MatchCandidateRepo::new(maint)
        .retire(id, None)
        .await
        .expect("retire on the maintenance role");
    assert_eq!(status_of(&pool, id).await, "stale");
    repo.upsert(
        lo,
        hi,
        0.97,
        serde_json::json!({"k": 2}),
        "pending",
        None,
        None,
        None,
    )
    .await
    .expect("matcher re-touch of a stale row on the application role");
    assert_eq!(status_of(&pool, id).await, "stale");
}

/// Migration 345 (backlog 9a9d6850): the application role writes no
/// belief-propagation message. Neither the upsert (INSERT ... ON CONFLICT DO
/// UPDATE) nor the clear runs on it, nor a direct UPDATE or DELETE of another
/// writer's message; the same repository calls still run on a maintenance
/// session, which is where they belong.
///
/// Fails on 310 and earlier: 077's grants let the application role upsert,
/// rewrite and clear any message (the allowlist's old `DERIVED_BP` entry).
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_writes_no_bp_message(pool: PgPool) {
    use epigraph_db::FactorRepository;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "w11-bp").await;
    let a = fixture::seed_public_claim(&pool, agent, &format!("w11 bp a {}", Uuid::new_v4())).await;
    let b = fixture::seed_public_claim(&pool, agent, &format!("w11 bp b {}", Uuid::new_v4())).await;
    let edge = fixture::seed_edge(&pool, a, b).await;
    let factor: Uuid =
        sqlx::query_scalar("SELECT id FROM factors WHERE properties->>'source_edge_id' = $1::text")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("the edge trigger minted the factor");

    // The maintenance half: the repository's writers run there.
    let maint = role_pool(&pool, "epigraph_maintenance").await;
    for iteration in [1, 2] {
        FactorRepository::upsert_bp_message(
            &maint,
            factor,
            a,
            "factor_to_var",
            &serde_json::json!([0.6, 0.4]),
            iteration,
        )
        .await
        .expect("bp message upsert on a maintenance session");
    }
    let message = |pool: PgPool| async move {
        sqlx::query_as::<_, (i32, serde_json::Value)>(
            "SELECT iteration, message FROM bp_messages WHERE factor_id = $1 AND variable_id = $2",
        )
        .bind(factor)
        .bind(a)
        .fetch_one(&pool)
        .await
        .expect("read the message")
    };
    assert_eq!(
        message(pool.clone()).await,
        (2, serde_json::json!([0.6, 0.4])),
        "CALIBRATION: the second maintenance upsert took the ON CONFLICT DO UPDATE arm"
    );

    // The application half: every write is refused, and nothing changes.
    let app = app_pool(&pool, 2).await;
    let up = FactorRepository::upsert_bp_message(
        &app,
        factor,
        a,
        "factor_to_var",
        &serde_json::json!([0.99, 0.01]),
        3,
    )
    .await;
    assert_eq!(
        up.as_ref().err().and_then(db_err_code).as_deref(),
        Some("42501"),
        "bp message upsert on the application role: {up:?}"
    );
    let fresh = FactorRepository::upsert_bp_message(
        &app,
        factor,
        b,
        "factor_to_var",
        &serde_json::json!([0.99, 0.01]),
        1,
    )
    .await;
    assert_eq!(
        fresh.as_ref().err().and_then(db_err_code).as_deref(),
        Some("42501"),
        "a new bp message on the application role: {fresh:?}"
    );
    let cleared = FactorRepository::clear_bp_messages(&app).await;
    assert_eq!(
        cleared.as_ref().err().and_then(db_err_code).as_deref(),
        Some("42501"),
        "the clear on the application role: {cleared:?}"
    );
    let r = sqlx::query("UPDATE bp_messages SET message = '[1.0, 0.0]' WHERE factor_id = $1")
        .bind(factor)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "UPDATE bp_messages");
    let r = sqlx::query("DELETE FROM bp_messages WHERE factor_id = $1")
        .bind(factor)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "DELETE bp_messages");
    let r = sqlx::query("TRUNCATE bp_messages").execute(&app).await;
    assert_eq!(
        sqlstate(r).as_deref(),
        Some("42501"),
        "TRUNCATE bp_messages"
    );
    assert_eq!(
        message(pool.clone()).await,
        (2, serde_json::json!([0.6, 0.4])),
        "the message is exactly as the maintenance session wrote it"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bp_messages WHERE factor_id = $1")
        .bind(factor)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "no message was added");
    let read: i64 = sqlx::query_scalar("SELECT count(*) FROM bp_messages WHERE factor_id = $1")
        .bind(factor)
        .fetch_one(&app)
        .await
        .expect("the application role still reads bp_messages");
    assert_eq!(read, 1);

    let cleared = FactorRepository::clear_bp_messages(&maint)
        .await
        .expect("the clear on a maintenance session");
    assert!(cleared >= 1);
}

/// Migration 118 section 6: the append-only tables keep INSERT and lose
/// UPDATE/DELETE, the writer-less ones lose every write, and rows removed by a
/// foreign-key cascade from a table the application still deletes
/// (graph_cluster_runs -> graph_neighborhoods -> neighborhood_edges) still go:
/// the referential action does not need the session to hold DELETE on the
/// child.
#[sqlx::test(migrations = "../../migrations")]
async fn append_only_tables_keep_insert_and_cascades_still_clear_them(pool: PgPool) {
    let app = app_pool(&pool, 2).await;

    let theme: Uuid =
        sqlx::query_scalar("INSERT INTO claim_themes (label) VALUES ('w11') RETURNING id")
            .fetch_one(&app)
            .await
            .expect("claim_themes insert on the application role");
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO graph_cluster_runs (run_id, cluster_count) VALUES ($1, 2)")
        .bind(run)
        .execute(&app)
        .await
        .expect("graph_cluster_runs insert on the application role");
    let mut hoods = Vec::new();
    for label in ["a", "b"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO graph_neighborhoods (run_id, theme_id, label, size) \
             VALUES ($1, $2, $3, 1) RETURNING id",
        )
        .bind(run)
        .bind(theme)
        .bind(label)
        .fetch_one(&app)
        .await
        .expect("graph_neighborhoods INSERT is kept");
        hoods.push(id);
    }
    hoods.sort();
    sqlx::query(
        "INSERT INTO neighborhood_edges (run_id, neighborhood_a, neighborhood_b, weight) \
         VALUES ($1, $2, $3, 0.5)",
    )
    .bind(run)
    .bind(hoods[0])
    .bind(hoods[1])
    .execute(&app)
    .await
    .expect("neighborhood_edges INSERT is kept");

    for (t, set) in [
        ("graph_neighborhoods", "size = size"),
        ("neighborhood_edges", "weight = weight"),
        ("provenance_log", "id = id"),
        ("learning_events", "id = id"),
        ("trace_parents", "trace_id = trace_id"),
    ] {
        let r = sqlx::query(&format!("UPDATE {t} SET {set}"))
            .execute(&app)
            .await;
        assert_eq!(sqlstate(r).as_deref(), Some("42501"), "UPDATE {t}");
        let r = sqlx::query(&format!("DELETE FROM {t}")).execute(&app).await;
        assert_eq!(sqlstate(r).as_deref(), Some("42501"), "DELETE {t}");
    }
    for t in NO_WRITE {
        let r = sqlx::query(&format!("INSERT INTO {t} DEFAULT VALUES"))
            .execute(&app)
            .await;
        assert_eq!(
            sqlstate(r).as_deref(),
            Some("42501"),
            "INSERT {t} (no writer)"
        );
    }

    // The cascade: deleting the run (still application-deletable, derived
    // clustering state) removes its neighborhoods and their edges.
    let n = sqlx::query("DELETE FROM graph_cluster_runs WHERE run_id = $1")
        .bind(run)
        .execute(&app)
        .await
        .expect("a cascading delete from a parent the application still deletes")
        .rows_affected();
    assert_eq!(n, 1);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM graph_neighborhoods WHERE run_id = $1) \
              + (SELECT count(*) FROM neighborhood_edges WHERE run_id = $1)",
    )
    .bind(run)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0, "the cascade cleared the children");
}

/// Migration 189 (backlog 796c55aa): `events` is append-only for the
/// application role. It keeps INSERT (the event bus and every best-effort
/// publish) and SELECT, but an application session can neither delete a
/// provenance event (`claim.created` here), nor rewrite one, nor truncate the
/// table. A refused delete also leaves the edge that names the event: the
/// INVOKER trigger `events_cascade_edges` never runs.
///
/// Fails on 188 and earlier: the application role holds DELETE and UPDATE on
/// `events` (077; `("events", OPERATIONAL)` was allowlisted), so the delete
/// removes the event and its edge. The TRUNCATE refusal is a regression pin
/// only: 077 never granted the application role TRUNCATE, so it passes on the
/// base too. The maintenance half (since 250 the maintenance role is refused
/// too) is `neither_role_deletes_a_provenance_event_directly`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_delete_or_rewrite_events(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "b03-events").await;

    // Control: the request path still appends (and reads) events.
    let payload = serde_json::json!({ "claim_id": Uuid::new_v4() });
    let event = epigraph_db::EventRepository::insert(&app, "claim.created", Some(agent), &payload)
        .await
        .expect("an event INSERT on the application role");
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE id = $1")
        .bind(event)
        .fetch_one(&app)
        .await
        .expect("an event SELECT on the application role");
    assert_eq!(seen, 1);

    // An edge that names the event (seeded on the superuser pool).
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'event', $2, 'agent', 'TEST_EDGE')",
    )
    .bind(event)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("an edge naming the event");

    let r = sqlx::query("DELETE FROM events WHERE id = $1")
        .bind(event)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "DELETE events");
    let r = sqlx::query("UPDATE events SET payload = '{}'::jsonb WHERE id = $1")
        .bind(event)
        .execute(&app)
        .await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "UPDATE events");
    let r = sqlx::query("TRUNCATE events").execute(&app).await;
    assert_eq!(sqlstate(r).as_deref(), Some("42501"), "TRUNCATE events");

    let (events_left, edges_left, kept): (i64, i64, serde_json::Value) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM events WHERE id = $1), \
                (SELECT count(*) FROM edges WHERE source_id = $1), \
                (SELECT payload FROM events WHERE id = $1)",
    )
    .bind(event)
    .fetch_one(&pool)
    .await
    .expect("read back");
    assert_eq!(events_left, 1, "the provenance event survives");
    assert_eq!(edges_left, 1, "the edge naming it survives");
    assert_eq!(kept, payload, "its payload is unchanged");
}

/// Migrations 186, 189 and 250 together: neither role deletes an `events`
/// row directly any more. 189 took DELETE and UPDATE on `events` from the
/// application role; 250 took them from the maintenance role too (backlog
/// 062d7767), whose retention job now prunes telemetry only through
/// `epigraph_prune_telemetry_events` (`events_telemetry_prune_definer.rs`).
///
/// `role_pool` uses SET SESSION AUTHORIZATION, so `session_user` and
/// `current_user` are both `epigraph_maintenance` (the superuser fixture does
/// not mask the grant check).
///
/// Fails on 249 and earlier: 186's grant lets the maintenance role delete the
/// provenance event, and 024's INVOKER trigger `events_cascade_edges` removes
/// the edge naming it in the same statement.
#[sqlx::test(migrations = "../../migrations")]
async fn neither_role_deletes_a_provenance_event_directly(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "b03-events-maint").await;
    let payload = serde_json::json!({ "claim_id": Uuid::new_v4() });
    let event = epigraph_db::EventRepository::insert(&pool, "claim.created", Some(agent), &payload)
        .await
        .expect("seed an event");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'event', $2, 'agent', 'TEST_EDGE')",
    )
    .bind(event)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("an edge naming the event");

    let maint = role_pool(&pool, "epigraph_maintenance").await;
    let deleted = sqlx::query("DELETE FROM events WHERE id = $1")
        .bind(event)
        .execute(&maint)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| {
            e.as_database_error()
                .and_then(|d| d.code().map(|c| c.into_owned()))
                .unwrap_or_else(|| e.to_string())
        });
    maint.close().await;

    let (events_left, edges_left): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM events WHERE id = $1), \
                (SELECT count(*) FROM edges WHERE source_id = $1)",
    )
    .bind(event)
    .fetch_one(&pool)
    .await
    .expect("read back");
    let grants: (bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('epigraph_maintenance', 'public.events', 'DELETE'), \
                has_table_privilege('epigraph_app', 'public.events', 'DELETE'), \
                has_table_privilege('epigraph_app', 'public.events', 'UPDATE')",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");

    assert_eq!(
        (deleted, events_left, edges_left, grants),
        (Err("42501".to_string()), 1, 1, (false, false, false)),
        "(maintenance DELETE, events left, edges left, (maintenance DELETE grant, app DELETE \
         grant, app UPDATE grant)): the maintenance role is refused, the event and the edge \
         naming it stay, and neither role holds DELETE"
    );
}

/// Migration 118 section 7: an application session cannot write an `oauth.`
/// audit event (only the definers can), while its own `oauth_...` provisioning
/// events and unrelated events still land.
#[sqlx::test(migrations = "../../migrations")]
async fn oauth_audit_events_are_written_only_by_the_definers(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    for forged in [
        "oauth.client_approved",
        "oauth.refresh_token_reuse",
        "oauth.refresh_token_grace",
    ] {
        let r = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, '{}'::jsonb)",
        )
        .bind(forged)
        .execute(&app)
        .await;
        assert_eq!(sqlstate(r).as_deref(), Some("42501"), "forged {forged}");
    }
    for own in [
        "oauth_provision_denied",
        "oauth_human_provisioned",
        "rate_limited",
    ] {
        sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, false, '{}'::jsonb)",
        )
        .bind(own)
        .execute(&app)
        .await
        .unwrap_or_else(|e| panic!("{own} on the application role: {e}"));
    }
}

/// Migration 118 section 8: an agent may still record its LLM properties, but
/// may not rewrite the competence scopes the belief route discounts it by.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_cannot_rewrite_its_own_competence_scopes(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "w11-competence").await;
    sqlx::query(
        "UPDATE agents SET properties = properties || '{\"competence_scopes\": [\"chemistry\"]}' \
          WHERE id = $1",
    )
    .bind(agent)
    .execute(&pool)
    .await
    .expect("a privileged connection sets the scopes");
    let app = app_pool_as(&pool, agent).await;

    for patch in [
        "properties - 'competence_scopes'",
        "properties || '{\"competence_scopes\": [\"everything\"]}'",
    ] {
        let e = sqlx::query(&format!(
            "UPDATE agents SET properties = {patch} WHERE id = $1"
        ))
        .bind(agent)
        .execute(&app)
        .await
        .expect_err("the agent rewrites its own competence scopes");
        let d = e.as_database_error().expect("database error");
        assert_eq!(d.code().as_deref(), Some("42501"));
        assert!(d.message().contains("AG01"), "{}", d.message());
    }
    AgentRepository::set_llm_properties(&app, agent, "model-z", "hash-z")
        .await
        .expect("the LLM-property merge leaves the scopes alone and still works");
    let scopes: serde_json::Value =
        sqlx::query_scalar("SELECT properties -> 'competence_scopes' FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(scopes, serde_json::json!(["chemistry"]));
}

/// Migration 141 (drain U003): `revoked_access_tokens` is written ONLY through
/// `epigraph_access_token_revoke`, measured as the application role. The
/// definer records a live token once, ignores a token long past its expiry, and
/// is a maintenance-owned `SECURITY DEFINER` with a pinned `search_path` that
/// PUBLIC cannot execute. (UPDATE and DELETE are refused by
/// `credential_and_ledger_tables_refuse_direct_app_writes` through [`CLOSED`];
/// INSERT, which that test does not cover, is refused here.) Its clock-skew
/// margin is pinned by `access_token_revocation_prune_keeps_a_day_of_clock_skew_margin`
/// and `a_token_expired_inside_the_skew_margin_is_still_recorded`.
#[sqlx::test(migrations = "../../migrations")]
async fn access_token_revocations_go_through_the_definer(pool: PgPool) {
    use chrono::{Duration, Utc};
    use epigraph_db::RevokedAccessTokenRepository;
    let app = app_pool(&pool, 2).await;
    let client = Uuid::new_v4();

    // No direct INSERT: an application session cannot plant a row (or, by
    // CLOSED, rewrite or delete one).
    let ins = sqlx::query(
        "INSERT INTO revoked_access_tokens (jti, client_id, expires_at) \
         VALUES ($1, $2, now() + interval '5 minutes')",
    )
    .bind(Uuid::new_v4())
    .bind(client)
    .execute(&app)
    .await;
    assert_eq!(
        sqlstate(ins).as_deref(),
        Some("42501"),
        "INSERT revoked_access_tokens as epigraph_app"
    );

    // Through the definer, as the application role: recorded once, and read
    // back by the application role.
    let live = Uuid::new_v4();
    let exp = Utc::now() + Duration::minutes(5);
    assert!(
        RevokedAccessTokenRepository::revoke(&app, live, client, exp)
            .await
            .expect("revoke as epigraph_app")
    );
    assert!(
        !RevokedAccessTokenRepository::revoke(&app, live, client, exp)
            .await
            .expect("revoke again"),
        "a second revocation of one jti writes nothing"
    );
    assert!(RevokedAccessTokenRepository::is_revoked(&app, live)
        .await
        .expect("read as epigraph_app"));
    assert!(
        !RevokedAccessTokenRepository::is_revoked(&app, Uuid::new_v4())
            .await
            .expect("read as epigraph_app"),
        "an unknown jti is not revoked"
    );

    // A token a day and more past its expiry is refused by its own exp on any
    // host whose clock is within the margin; nothing is recorded.
    let expired = Uuid::new_v4();
    assert!(!RevokedAccessTokenRepository::revoke(
        &app,
        expired,
        client,
        Utc::now() - Duration::hours(25)
    )
    .await
    .expect("revoke long expired"));
    assert!(!RevokedAccessTokenRepository::is_revoked(&app, expired)
        .await
        .expect("read"));

    // Catalog: maintenance-owned definer, pinned search_path, no PUBLIC EXECUTE,
    // EXECUTE for the application role.
    let (definer, owner, config, public_exec, app_exec): (bool, String, String, bool, bool) =
        sqlx::query_as(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, \
                    coalesce(array_to_string(p.proconfig, ';'), ''), \
                    has_function_privilege('public', p.oid, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', p.oid, 'EXECUTE') \
               FROM pg_proc p \
              WHERE p.oid = 'public.epigraph_access_token_revoke(uuid, uuid, timestamptz)'::regprocedure",
        )
        .fetch_one(&pool)
        .await
        .expect("catalog");
    assert!(definer, "SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance");
    assert!(
        config.starts_with("search_path=pg_catalog"),
        "the definer pins its search_path, got {config:?}"
    );
    assert!(!public_exec, "PUBLIC must not execute the revoke definer");
    assert!(app_exec, "epigraph_app executes the revoke definer");
}

/// Clock skew (drain U003 follow-up): the definer compares `expires_at` with the
/// DATABASE clock, while the API and the MCP server check a token's `exp` on
/// their OWN clock with zero leeway. A row pruned while some API host still
/// thinks its token unexpired re-admits a revoked token there. So the lazy
/// prune keeps a day of margin: a row 2 h or 23 h past expiry survives a
/// revocation (and still answers `is_revoked`), one 25 h past is pruned.
#[sqlx::test(migrations = "../../migrations")]
async fn access_token_revocation_prune_keeps_a_day_of_clock_skew_margin(pool: PgPool) {
    use chrono::{Duration, Utc};
    use epigraph_db::RevokedAccessTokenRepository;
    let app = app_pool(&pool, 2).await;
    let client = Uuid::new_v4();

    let (two_h, twenty_three_h, twenty_five_h) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    sqlx::query(
        "INSERT INTO revoked_access_tokens (jti, client_id, expires_at) VALUES \
         ($1, $4, now() - interval '2 hours'), \
         ($2, $4, now() - interval '23 hours'), \
         ($3, $4, now() - interval '25 hours')",
    )
    .bind(two_h)
    .bind(twenty_three_h)
    .bind(twenty_five_h)
    .bind(client)
    .execute(&pool)
    .await
    .expect("seed expired rows as the owner");

    // Any revocation prunes, as the application role.
    assert!(RevokedAccessTokenRepository::revoke(
        &app,
        Uuid::new_v4(),
        client,
        Utc::now() + Duration::minutes(5)
    )
    .await
    .expect("a revocation prunes"));

    let mut left: Vec<Uuid> =
        sqlx::query_scalar("SELECT jti FROM revoked_access_tokens WHERE jti = ANY($1)")
            .bind(vec![two_h, twenty_three_h, twenty_five_h])
            .fetch_all(&pool)
            .await
            .unwrap();
    left.sort();
    let mut kept = vec![two_h, twenty_three_h];
    kept.sort();
    assert_eq!(
        left, kept,
        "rows 2 h and 23 h past expiry are inside the 24 h skew margin and must \
         survive the prune; only the row 25 h past is pruned"
    );
    // The property a host whose clock lags the database relies on.
    assert!(
        RevokedAccessTokenRepository::is_revoked(&app, two_h)
            .await
            .expect("read as epigraph_app"),
        "a token 2 h past its expiry on the database clock is still revoked"
    );
    assert!(
        !RevokedAccessTokenRepository::is_revoked(&app, twenty_five_h)
            .await
            .expect("read as epigraph_app"),
        "the row 25 h past expiry is outside the margin and was pruned"
    );
}

/// Clock skew, the write side: `/oauth/revoke` verifies the token's signature
/// but not its expiry, so this guard alone decides whether a token just past
/// `exp` is recorded. If it declined such a token on the database clock, a host
/// lagging the database would keep admitting a token whose revocation was
/// answered 200. The definer therefore records any token less than the 24 h
/// margin past its expiry. The
/// 23 h case pins this insert guard to the same (23 h, 25 h] window as the
/// prune (the 25 h decline is in `access_token_revocations_go_through_the_definer`),
/// so the two checks the migration says to keep equal cannot drift apart.
#[sqlx::test(migrations = "../../migrations")]
async fn a_token_expired_inside_the_skew_margin_is_still_recorded(pool: PgPool) {
    use chrono::{Duration, Utc};
    use epigraph_db::RevokedAccessTokenRepository;
    let app = app_pool(&pool, 2).await;
    for hours in [2, 23] {
        let jti = Uuid::new_v4();
        assert!(
            RevokedAccessTokenRepository::revoke(
                &app,
                jti,
                Uuid::new_v4(),
                Utc::now() - Duration::hours(hours)
            )
            .await
            .expect("revoke as epigraph_app"),
            "a token {hours} h past its expiry on the database clock may still be \
             live on a lagging API host: the definer must record it"
        );
        assert!(
            RevokedAccessTokenRepository::is_revoked(&app, jti)
                .await
                .expect("read as epigraph_app"),
            "a token recorded {hours} h past its expiry answers is_revoked"
        );
    }
}

/// A random 32-byte stand-in for an agent's Ed25519 public key.
fn random_public_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    key
}

/// Migration 213 (backlog 950696a1): an agent assertion's nonce is consumed
/// ONLY through `epigraph_oauth_assertion_nonce_consume`, measured as the
/// application role. The first presentation of a `(public key, nonce)` records
/// it (`true`), a second is a replay (`false`), the same nonce under another
/// key is that key's own first use, and the definer refuses a malformed key, a
/// malformed nonce and an unbounded expiry. (UPDATE and DELETE are refused through
/// [`CLOSED`], INSERT through [`NO_WRITE`].) The prune is pinned by
/// `assertion_nonce_prune_removes_only_rows_past_their_window`.
#[sqlx::test(migrations = "../../migrations")]
async fn assertion_nonces_are_consumed_once_through_the_definer(pool: PgPool) {
    use chrono::{Duration, Utc};
    use epigraph_db::{AssertionNonceRepository, NonceConsumption};
    let app = app_pool(&pool, 2).await;
    let (key, other) = (random_public_key(), random_public_key());
    let nonce: [u8; 16] = Uuid::new_v4().into_bytes();
    let exp = Utc::now() + Duration::minutes(6);

    // No direct INSERT: an application session cannot plant a nonce (and, by
    // CLOSED, cannot delete one to re-open a replay).
    let ins = sqlx::query(
        "INSERT INTO oauth_assertion_nonces (agent_public_key, nonce, expires_at) \
         VALUES ($1, $2, now() + interval '5 minutes')",
    )
    .bind(key.to_vec())
    .bind(nonce.to_vec())
    .execute(&app)
    .await;
    assert_eq!(
        sqlstate(ins).as_deref(),
        Some("42501"),
        "INSERT oauth_assertion_nonces as epigraph_app"
    );

    assert_eq!(
        AssertionNonceRepository::consume(&app, &key, &nonce, exp)
            .await
            .expect("consume as epigraph_app"),
        NonceConsumption::Recorded,
        "the first presentation of a nonce is recorded"
    );
    assert_eq!(
        AssertionNonceRepository::consume(&app, &key, &nonce, exp)
            .await
            .expect("consume again"),
        NonceConsumption::Replay,
        "a second presentation of one (key, nonce) is a replay"
    );
    assert_eq!(
        AssertionNonceRepository::consume(&app, &other, &nonce, exp)
            .await
            .expect("consume under another key"),
        NonceConsumption::Recorded,
        "a nonce is keyed by its public key: another key's first use is not a replay"
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_assertion_nonces WHERE agent_public_key = ANY($1)",
    )
    .bind(vec![key.to_vec(), other.to_vec()])
    .fetch_one(&app)
    .await
    .expect("the application role reads the table");
    assert_eq!(n, 2, "one row per (key, nonce), the replay wrote nothing");

    // An expiry already past on the database clock records nothing and is
    // reported as EXPIRED (clock skew), not as a replay: the nonce is new.
    let late: [u8; 16] = Uuid::new_v4().into_bytes();
    assert_eq!(
        AssertionNonceRepository::consume(&app, &key, &late, Utc::now() - Duration::seconds(1))
            .await
            .expect("consume past its window"),
        NonceConsumption::Expired,
        "an expiry already past is skew, not a replay"
    );
    let late_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_assertion_nonces WHERE agent_public_key = $1 AND nonce = $2",
    )
    .bind(key.to_vec())
    .bind(late.to_vec())
    .fetch_one(&app)
    .await
    .expect("count the late nonce");
    assert_eq!(late_rows, 0, "an expired presentation records nothing");

    // Malformed input is refused, not recorded.
    let soon = Utc::now() + Duration::minutes(6);
    for (what, bad_key, nonce, exp) in [
        ("a 31-byte key", vec![1u8; 31], vec![0u8; 16], soon),
        ("a 33-byte key", vec![1u8; 33], vec![0u8; 16], soon),
        ("a 15-byte nonce", key.to_vec(), vec![0u8; 15], soon),
        ("a 17-byte nonce", key.to_vec(), vec![0u8; 17], soon),
        (
            "an expiry two hours ahead",
            key.to_vec(),
            vec![0u8; 16],
            Utc::now() + Duration::hours(2),
        ),
    ] {
        let err = AssertionNonceRepository::consume(&app, &bad_key, &nonce, exp)
            .await
            .expect_err(what);
        let epigraph_db::DbError::QueryFailed { source } = &err else {
            panic!("{what}: {err:?}");
        };
        assert_eq!(
            source.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("22023"),
            "{what}: {err:?}"
        );
    }

    // Catalog: maintenance-owned definer on 172's path, no PUBLIC EXECUTE,
    // EXECUTE for the application role.
    let (definer, owner, config, public_exec, app_exec): (bool, String, String, bool, bool) =
        sqlx::query_as(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, \
                    coalesce(array_to_string(p.proconfig, ';'), ''), \
                    has_function_privilege('public', p.oid, 'EXECUTE'), \
                    has_function_privilege('epigraph_app', p.oid, 'EXECUTE') \
               FROM pg_proc p \
              WHERE p.oid = 'public.epigraph_oauth_assertion_nonce_consume(bytea, bytea, \
                                                                           timestamptz)'::regprocedure",
        )
        .fetch_one(&pool)
        .await
        .expect("catalog");
    assert!(definer, "SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance");
    assert_eq!(config, "search_path=pg_catalog, pg_temp");
    assert!(!public_exec, "PUBLIC must not execute the nonce definer");
    assert!(app_exec, "epigraph_app executes the nonce definer");
}

/// The lazy prune deletes only rows already past their `expires_at` (on the
/// database clock), so a nonce is never forgotten while its assertion is still
/// inside the freshness window.
#[sqlx::test(migrations = "../../migrations")]
async fn assertion_nonce_prune_removes_only_rows_past_their_window(pool: PgPool) {
    use chrono::{Duration, Utc};
    use epigraph_db::{AssertionNonceRepository, NonceConsumption};
    let app = app_pool(&pool, 2).await;
    let key = random_public_key();
    let (live, dead) = (Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes());
    sqlx::query(
        "INSERT INTO oauth_assertion_nonces (agent_public_key, nonce, expires_at) VALUES \
         ($1, $2, now() + interval '10 seconds'), ($1, $3, now() - interval '1 second')",
    )
    .bind(key.to_vec())
    .bind(live.to_vec())
    .bind(dead.to_vec())
    .execute(&pool)
    .await
    .expect("seed as the owner");

    // Any consume prunes, as the application role.
    let fresh: [u8; 16] = Uuid::new_v4().into_bytes();
    assert_eq!(
        AssertionNonceRepository::consume(
            &app,
            &random_public_key(),
            &fresh,
            Utc::now() + Duration::minutes(6)
        )
        .await
        .expect("a consume prunes"),
        NonceConsumption::Recorded
    );

    let left: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT nonce FROM oauth_assertion_nonces WHERE agent_public_key = $1")
            .bind(key.to_vec())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        left,
        vec![live.to_vec()],
        "only the row past its window is pruned; the live one still refuses a replay"
    );
    assert_eq!(
        AssertionNonceRepository::consume(&app, &key, &live, Utc::now() + Duration::minutes(6))
            .await
            .expect("replay of the live nonce"),
        NonceConsumption::Replay,
        "the surviving row still refuses its replay"
    );
}
