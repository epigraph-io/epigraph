//! What each site of the raw pool is SPENT on, and the pools that are not
//! `AppState`'s.
//!
//! [`SPENT`] pins, for every function in [`super::REGISTER`], the use of each
//! of its sites, so a read traded for a write fails although the count holds.
//! [`OTHER_POOLS`] registers, in the same exact form, every use of a pool that
//! does not come from the `AppState` field: a `PgPool` parameter, a struct
//! field of that type, a call that returns a pool or a connection or
//! transaction taken from one, a pool opened on the spot, and everything in
//! `src/bin/`.
//!
//! # The words of a use
//!
//! * `let`: bound to a local, whose own uses are listed;
//! * `.begin`: the method called on the pool (`.clone()`, `.await` and `?` are
//!   looked through);
//! * `Repo::list`, `helper`, `.get`: the innermost call it is an argument of;
//! * `.execute(UPDATE claims)`: for a statement, its writes, or `SELECT` and
//!   what it reads from; the name of the SQL when neither the function nor a
//!   constant of its file gives it;
//! * `State {}`, `param`, `expr`: a struct literal or pattern, a parameter of
//!   the function, anything else.
//!
//! A pool named inside a macro, or bound by a pattern other than a plain
//! `let`, is one site; a callee's own statements are at the callee.

use super::{
    alias_bound, all_sources, blank_test_items, call_end, enclosing, fn_spans, ident_at, is_ident,
    mutating_handlers, sanitize, sources, state_pool_sites, with_aliases, Class, FnSpan, CEREMONY,
    OAUTH, POSTURE, REGISTER,
};
use std::collections::{BTreeMap, BTreeSet};
use Class::{NoRowSecurity, PreViewer, ReadOnly, ReadsBeforeTheStamp, Wiring};

const SIGNER: &str = "boot: resolves the agent whose key signs this server's edges and registers \
     it when the key has none; the signer is the server's own, so no caller's viewer applies";
const WATCH: &str = "the background check that the server's signing key is still admitted; no \
     request, no viewer";
const MIGRATE: &str = "applies the embedded migrations on a pool of the migration login, before \
     any request is served";
const WEBHOOK: &str = "the webhook fan-out: reads whether each subscription's owner may see an \
     event, for the owner's viewer, which it resolves on this pool; writes nothing";
const GAUGE: &str = "samples a count for a metric over the whole instance; the metric names no \
     tenant";

type Uses = BTreeMap<(String, String), String>;

/// `(file under src/, function, uses)`: one row per row of the register.
#[rustfmt::skip]
const SPENT: &[(&str, &str, &str)] = &[
    ("jobs_drain.rs", "build_job_runner",
        "Arc::clone; let"),
    ("lib.rs", "build_app_for_tests_with_admin_cascade",
        ".with_maintenance_pool; let"),
    ("mcp_write_host.rs", "from_state",
        "Ctx::for_attesting_signer"),
    ("middleware/bearer.rs", "access_token_is_revoked",
        "epigraph_db::RevokedAccessTokenRepository::is_revoked"),
    ("middleware/bearer.rs", "admit_delegated",
        "epigraph_db::AgentRepository::delegated_principal_pool"),
    ("middleware/bearer.rs", "extract_viewer",
        "epigraph_db::AgentRepository::operator_of_author_pool; epigraph_db::Viewer::resolve"),
    ("middleware/rate_limit.rs", "refuse_if_limited",
        "SecurityEventRepository::log; let"),
    ("oauth/authorize.rs", "authorize_endpoint",
        "AuthorizeSessionRepository::create; OAuthClientRepository::get_by_client_id"),
    ("oauth/authorize.rs", "callback_endpoint",
        "AuthorizeSessionRepository::find_by_state; AuthorizeSessionRepository::transition_to_consent"),
    ("oauth/authorize.rs", "consent_endpoint",
        "AuthorizationCodeRepository::create; AuthorizeSessionRepository::take"),
    ("oauth/device.rs", "exchange_endpoint",
        "crate::oauth::providers::provision::emit_oauth_audit"),
    ("oauth/providers/provision.rs", "provision_external_user",
        "RefreshTokenRepository::create"),
    ("oauth/providers/provision.rs", "provision_external_user_client",
        "OAuthClientRepository::create; OAuthClientRepository::get_by_client_id; OAuthClientRepository::get_by_id; emit_oauth_audit x3"),
    ("oauth/register.rs", "register_endpoint",
        "OAuthClientRepository::create; OAuthClientRepository::get_by_client_id_any_status; crate::oauth::scopes::hand_out"),
    ("oauth/revoke.rs", "revoke_endpoint",
        "RefreshTokenRepository::revoke_by_hash; RevokedAccessTokenRepository::revoke"),
    ("oauth/run_token.rs", "handle_run_token_grant",
        "decide; epigraph_db::SecurityEventRepository::log x2; let"),
    ("oauth/scopes.rs", "grantable",
        "AdminScopeEnforcement::read; AdminScopeEnforcement::record_would_strip; let"),
    ("oauth/token.rs", "burn_refresh_token",
        "epigraph_db::repos::refresh_token::RefreshTokenRepository::revoke"),
    ("oauth/token.rs", "consume_assertion_nonce",
        "epigraph_db::AssertionNonceRepository::consume"),
    ("oauth/token.rs", "handle_authorization_code",
        "AuthorizationCodeRepository::consume; OAuthClientRepository::get_by_client_id_any_status; OAuthClientRepository::get_by_id; crate::oauth::providers::provision::emit_oauth_audit; epigraph_db::repos::refresh_token::RefreshTokenRepository::create_issued_to"),
    ("oauth/token.rs", "handle_client_credentials",
        "OAuthClientRepository::get_by_client_id"),
    ("oauth/token.rs", "handle_elevate_grant",
        ".acquire; OAuthClientRepository::get_by_client_id; drop; epigraph_db::ElevationCeremony::redeem"),
    ("oauth/token.rs", "handle_external_grant",
        "crate::oauth::providers::provision::emit_oauth_audit"),
    ("oauth/token.rs", "handle_refresh_token",
        "OAuthClientRepository::get_by_id x2; RefreshTokenRepository::check; RefreshTokenRepository::family_of; RefreshTokenRepository::rotate; crate::oauth::providers::provision::emit_oauth_audit"),
    ("oauth/token.rs", "materialise_principal_agent",
        ".begin; .commit; AgentRepository::ensure_for_client"),
    ("oauth/token.rs", "record_v1_assertion",
        "SecurityEventRepository::log"),
    ("oauth/token.rs", "refuse_non_verifier_agent_key",
        "epigraph_db::AgentRepository::key_kind_of_public_key"),
    ("oauth/token.rs", "refuse_operated_agent",
        "AgentRepository::operator_of_author_pool"),
    ("oauth/token_exchange.rs", "handle_token_exchange_grant",
        "OAuthClientRepository::get_by_id"),
    ("routes/admin.rs", "approve_client",
        "crate::oauth::scopes::hand_out; let"),
    ("routes/admin.rs", "register_entity_type",
        "EntityTypeRepository::core_status; EntityTypeRepository::tenancy_precondition; EntityTypeRepository::upsert_non_core"),
    ("routes/agent_keys.rs", "list_agent_keys",
        "AgentKeyRepository::list_by_agent"),
    ("routes/belief.rs", "submit_evidence",
        ".fetch_all(SELECT claims); .fetch_all(SELECT mass_functions); .fetch_optional(SELECT agents); epigraph_db::CommunityRepository::communities_for_perspective; epigraph_db::CommunityRepository::member_perspective_ids; epigraph_db::ConflictDensityRepository::for_frames; epigraph_db::ContextRepository::list_for_frame; epigraph_db::EdgeRepository::get_by_source; epigraph_db::EdgeRepository::get_by_target; epigraph_db::FrameRepository::get_by_id; let; record_event x8"),
    ("routes/claims.rs", "create_claim_core",
        ".acquire; ClaimRepository::resolve_write_decl; epigraph_db::AgentRepository::get_by_id; epigraph_db::visibility::Viewer::resolve"),
    ("routes/elevate.rs", "anchored",
        ".acquire; PasskeyCeremony::anchor"),
    ("routes/elevate.rs", "ceremony_conn",
        ".acquire"),
    ("routes/elevate.rs", "enroll_anchor_challenge",
        ".acquire; PasskeyCeremony::store_anchor_challenge"),
    ("routes/elevate.rs", "enroll_anchor_finish",
        ".acquire; PasskeyCeremony::admit"),
    ("routes/elevate.rs", "enroll_challenge",
        ".acquire; PasskeyCeremony::store_challenge"),
    ("routes/elevate.rs", "enroll_finish",
        ".acquire; PasskeyCeremony::complete; PasskeyCeremony::store_pending"),
    ("routes/elevate.rs", "live",
        ".acquire; PasskeyCeremony::live_enrollment"),
    ("routes/elevate.rs", "pending_of",
        ".acquire; PasskeyCeremony::pending"),
    ("routes/events.rs", "create_event",
        "epigraph_db::EventRepository::get_latest_version; epigraph_db::EventRepository::insert"),
    ("routes/events.rs", "graph_snapshot",
        "epigraph_db::EventRepository::get_latest_version; epigraph_db::EventRepository::list_query"),
    ("routes/events.rs", "list_events",
        "epigraph_db::EventRepository::list_query"),
    ("routes/hypothesis.rs", "create_hypothesis",
        ".acquire; drop; epigraph_db::ClaimRepository::default_decl_for_author; epigraph_db::Viewer::resolve_conn"),
    ("routes/papers.rs", "create_paper",
        "epigraph_db::ClaimRepository::default_decl_for_author_pool"),
    ("routes/policies.rs", "create_challenge",
        "crate::routes::workflows::get_or_create_system_agent; epigraph_db::ClaimRepository::default_decl_for_author_pool"),
    ("routes/policies.rs", "get_challenge",
        "epigraph_db::PolicyRepository::get_challenge"),
    ("routes/revoke_signature.rs", "revoke_claim_signature",
        ".begin; .commit; .execute(UPDATE claims); .fetch_one(INSERT INTO claim_signature_revocations); .fetch_one(SELECT claim_signature_revocations); .fetch_optional(SELECT claim_signature_revocations); .fetch_optional(SELECT claims) x2"),
    ("routes/submit.rs", "persist_packet",
        ".acquire x2; AgentRepository::author_naming; AgentRepository::get_by_id; epigraph_db::ClaimRepository::resolve_write_decl; epigraph_db::visibility::Viewer::resolve; expr; let"),
    ("routes/submit.rs", "validate_packet",
        ".acquire; epigraph_db::repos::agent::AgentRepository::public_key_if_signer"),
    ("routes/webhooks.rs", "delete_webhook",
        "epigraph_db::WebhookSubscriptionRepository::delete_as_admin; epigraph_db::WebhookSubscriptionRepository::delete_owned"),
    ("routes/webhooks.rs", "register_webhook",
        "epigraph_db::WebhookSubscriptionRepository::insert_within_limit"),
    ("state.rs", "<item>",
        "item"),
    ("state.rs", "admin_scope_posture",
        ".armed"),
    ("state.rs", "assert_rls_posture",
        "Self::assert_rls_posture_on"),
    ("state.rs", "assert_tenancy_triggers_armed",
        "Self::assert_tenancy_triggers_armed_on"),
    ("state.rs", "begin_claim_write",
        ".begin; ClaimWriteTx::Unscoped"),
    ("state.rs", "load_entity_type_cache",
        "epigraph_db::EntityTypeRepository::list_all"),
    ("state.rs", "new",
        "Self {}; Self::with_db"),
    ("state.rs", "probe_rls_posture",
        "Self::probe_rls_posture_on"),
    ("state.rs", "rls_canary_visible",
        ".fetch_one(SELECT public.rls_canary); .fetch_one(SELECT to_regclass)"),
    ("state.rs", "warn_on_privileged_connection",
        "Self::warn_on_privileged_connection_on"),
    ("state.rs", "with_db",
        "Self {}; ingest_walks_for; param"),
    ("state.rs", "with_db_and_propagation_config",
        "Self {}; ingest_walks_for; param"),
    ("state.rs", "with_scoped_pool",
        "Self {}; Self::with_db; let"),
    ("tenancy_gauge.rs", "sample_canary",
        ".fetch_one(SELECT current_user::text)"),
];

/// `(file under src/, function, sites, uses, class, reason)`, exact both ways.
/// The same rules as the register's: a new row needs a class its handler may
/// hold and a reason that is true of what it writes.
#[rustfmt::skip]
const OTHER_POOLS: &[(&str, &str, usize, &str, Class, &str)] = &[
    ("bin/drain_jobs.rs", "main", 9,
        ".acquire; .with_maintenance_pool; drop; epigraph_db::probe_maintenance_privilege_conn; epigraph_db::repos::maintenance_lock::try_take; jobs_drain::build_job_runner; jobs_drain::drain_cancelling; let x2",
        Wiring, "a maintenance process, not a request: it opens the maintenance pool, checks its privilege, takes the drain lock on one connection and hands the pool to the job runner"),
    ("bin/epigraph-migrate.rs", "main", 5,
        ".acquire; .unwrap_or_else; epigraph_api::migrate::check_pgvector_version; epigraph_api::run_migrations; expr",
        Wiring, "the migration command: applies the migrations on the migration login, checks the pgvector version and, for a test harness that asks, grants it the seed role"),
    ("bin/server.rs", "main", 12,
        ".close; .sample; .sample_reseal_required; epigraph_api::boot::check_db_posture; epigraph_api::edge_signer::boot; epigraph_api::edge_signer::spawn_admission_watch; epigraph_api::run_migrations; epigraph_api::state::hydrate_webhook_store; epigraph_db::operator_binding::spawn_posture_watch; let x2; start_webhook_dispatcher",
        Wiring, "boot: migrates when asked, runs the posture gates and starts the background watches; it serves no request on the pool itself"),
    ("boot.rs", "check_db_posture", 6,
        "AppState::assert_rls_posture_on; AppState::assert_tenancy_triggers_armed_on; AppState::warn_on_privileged_connection_on; crate::migrate::check_pgvector_version; crate::passkey_boot::check_software_attestation_boot; epigraph_db::operator_binding::check_request_unit_boot",
        Wiring, POSTURE),
    ("edge_signer.rs", "boot", 1,
        "decide",
        Wiring, SIGNER),
    ("edge_signer.rs", "decide", 3,
        "AgentKeyRepository::signer_key_admission; find_signer; resolve_signer",
        Wiring, SIGNER),
    ("edge_signer.rs", "find_signer", 3,
        "AgentKeyRepository::rows_with_public_key; AgentRepository::get_by_id; AgentRepository::get_by_public_key",
        Wiring, SIGNER),
    ("edge_signer.rs", "load", 1,
        "decide",
        Wiring, SIGNER),
    ("edge_signer.rs", "resolve_signer", 2,
        "AgentRepository::create; find_signer",
        Wiring, SIGNER),
    ("edge_signer.rs", "resolve_signer_agent", 1,
        "resolve_signer",
        Wiring, SIGNER),
    ("edge_signer.rs", "spawn_admission_watch", 1,
        "watch_admission",
        Wiring, WATCH),
    ("edge_signer.rs", "watch_admission", 1,
        "epigraph_db::signer_admission::watch_signer_admission",
        Wiring, WATCH),
    ("migrate.rs", "check_pgvector_version", 1,
        ".fetch_optional(SELECT pg_extension)",
        Wiring, "reads the version of an extension from the catalog"),
    ("migrate.rs", "connect_migration_pool", 1,
        "expr",
        Wiring, MIGRATE),
    ("migrate.rs", "run_migrations", 1,
        "run_migrator",
        Wiring, MIGRATE),
    ("migrate.rs", "run_migrator", 3,
        ".acquire; .close; run_locked",
        Wiring, MIGRATE),
    ("oauth/providers/provision.rs", "emit_oauth_audit", 3,
        "SecurityEventRepository::log; expr; let",
        PreViewer, OAUTH),
    ("oauth/run_token.rs", "decide", 3,
        "AgentRepository::delegated_principal_pool; AgentRepository::run_token_principal_pool; OAuthClientRepository::get_by_client_id",
        PreViewer, OAUTH),
    ("oauth/scopes.rs", "hand_out", 1,
        "AdminScopeEnforcement::read",
        PreViewer, "reads the admin-scope switch for the token layer; an instance setting, no tenancy"),
    ("passkey_boot.rs", "check_software_attestation_boot", 1,
        "boot_state",
        Wiring, "boot: reads whether the database is armed for operator binding, and refuses to start on the answer; writes nothing"),
    ("routes/belief.rs", "record_event", 1,
        "epigraph_db::EventRepository::publish_or_log",
        NoRowSecurity, "inserts into `events`, which has no row security, after the caller's own transaction has committed"),
    ("routes/elevate.rs", "act_assert", 6,
        "AdminActCeremony::confirm; AdminActCeremony::passkeys; audited_standing_refusal; let; live_act; sqlx::Connection::begin",
        PreViewer, CEREMONY),
    ("routes/elevate.rs", "act_challenge", 4,
        "AdminActCeremony::passkeys; AdminActCeremony::store_challenge; let; live_act",
        PreViewer, CEREMONY),
    ("routes/elevate.rs", "act_page", 2,
        "let; live_act",
        PreViewer, CEREMONY),
    ("routes/elevate.rs", "ticket_assert", 6,
        "ElevationCeremony::confirm; ElevationCeremony::passkeys; audited_standing_refusal; let; live_ticket; sqlx::Connection::begin",
        PreViewer, CEREMONY),
    ("routes/elevate.rs", "ticket_challenge", 4,
        "ElevationCeremony::passkeys; ElevationCeremony::store_challenge; let; live_ticket",
        PreViewer, CEREMONY),
    ("routes/elevate.rs", "ticket_page", 2,
        "let; live_ticket",
        PreViewer, CEREMONY),
    ("routes/graph_query_utils.rs", "load_subgraph", 2,
        ".acquire; load_subgraph_conn",
        ReadOnly, "reads claims, evidence, traces and edges for the viewer it is passed, and agent names as the session may see them, on a connection with no principal the least audience; no route calls it"),
    ("routes/independence.rs", "analyze_independence", 1,
        "epigraph_db::AgentRepository::humans_of",
        ReadOnly, "reads which human each agent belongs to; the `agents` rows of principals are readable by every session, and no route calls it"),
    ("routes/webhooks.rs", "agent_is_not_operated", 1,
        "epigraph_db::AgentRepository::operator_of_author_pool",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "agent_may_receive", 3,
        "epigraph_db::ClaimRepository::hidden_claim_ids; epigraph_db::EdgeRepository::hidden_edge_ids; epigraph_db::Viewer::resolve",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "agent_principal_exists", 1,
        "epigraph_db::AgentRepository::get_by_id",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "deliver_event", 2,
        "prepare_event; send_owed",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "prepare_event", 1,
        "retain_visible_subscriptions",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "retain_visible_subscriptions", 3,
        "agent_is_not_operated; agent_may_receive; agent_principal_exists",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "send_owed", 1,
        "still_owed",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "start_webhook_dispatcher", 1,
        "start_webhook_dispatcher_with_egress",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "start_webhook_dispatcher_with_egress", 4,
        "expr; let; prepare_event; send_owed",
        ReadOnly, WEBHOOK),
    ("routes/webhooks.rs", "still_owed", 1,
        "retain_visible_subscriptions",
        ReadOnly, WEBHOOK),
    ("routes/workflows.rs", "get_or_create_system_agent", 2,
        ".acquire; epigraph_ingest_executor::get_or_create_system_agent",
        ReadsBeforeTheStamp, "resolves the registered system agent (on an unarmed database without one it creates the agent), the author of the challenge that `routes/policies.rs::create_challenge` then writes stamped with the caller's viewer"),
    ("state.rs", "assert_rls_posture_on", 1,
        "Self::probe_rls_posture_on",
        Wiring, POSTURE),
    ("state.rs", "assert_tenancy_triggers_armed_on", 3,
        ".fetch_all(SELECT pg_class); .fetch_all(SELECT pg_proc); .fetch_all(SELECT pg_trigger)",
        Wiring, POSTURE),
    ("state.rs", "hydrate_webhook_store", 1,
        "epigraph_db::WebhookSubscriptionRepository::list_active",
        Wiring, "boot: loads the active webhook subscriptions, whose table has no row security"),
    ("state.rs", "ingest_walks_for", 1,
        ".options",
        Wiring, "reads the size of the pool from its options; runs no statement"),
    ("state.rs", "new", 1,
        ".max_connections",
        Wiring, "builds the state"),
    ("state.rs", "probe_rls_posture_on", 3,
        ".fetch_one(SELECT pg_roles); .fetch_one(SELECT public.rls_canary); .fetch_one(SELECT to_regclass)",
        Wiring, POSTURE),
    ("state.rs", "warn_on_privileged_connection_on", 1,
        ".fetch_one(SELECT pg_roles)",
        Wiring, POSTURE),
    ("tenancy_gauge.rs", "sample", 1,
        "epigraph_db::CorpusStatsRepository::undeclared_writes_today",
        ReadOnly, GAUGE),
    ("tenancy_gauge.rs", "sample_reseal_required", 1,
        "epigraph_db::GroupRepository::count_reseal_required_older_than",
        ReadOnly, "reads `groups` for one number, the metric of re-keys past their deadline; no row, name or id of a group leaves it"),
];

/// The sum of [`OTHER_POOLS`]. It falls with the rows; a rise is the
/// maintainer's to approve, on a reason why the new site cannot be stamped.
const OTHER_POOLS_HIGH_WATER: usize = 120;

/// The workspace's functions outside this crate that return a pool, beside
/// `ScopedPool::inner`, which the register's own scan knows.
const POOL_FNS: &[&str] = &[
    "create_pool",
    "create_pool_from_options",
    "create_pool_with_options",
    "maintenance_source",
];

/// The names by which a tree says "pool".
struct Names {
    /// `PgPool`, `PgPoolOptions` and every `type` alias of them.
    types: BTreeSet<String>,
    /// Struct fields of such a type.
    fields: BTreeSet<String>,
    /// Functions that return one, or a connection or transaction they took
    /// from one.
    fns: BTreeSet<String>,
}

fn blanked(src: &str) -> Vec<char> {
    blank_test_items(&sanitize(src)).chars().collect()
}

/// Every identifier of `b`, as `(start, end, text)`.
fn idents(b: &[char]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !is_ident(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_ident(b[i]) {
            i += 1;
        }
        out.push((start, i, b[start..i].iter().collect()));
    }
    out
}

/// The first position at or after `at` that is not white space.
fn skip_space(b: &[char], mut at: usize) -> usize {
    while b.get(at).is_some_and(|c| c.is_whitespace()) {
        at += 1;
    }
    at
}

/// The last non-space position before `at`.
fn before(b: &[char], at: usize) -> Option<usize> {
    b[..at].iter().rposition(|c| !c.is_whitespace())
}

/// The mentions of a pool type: a known name, what this file's `use .. as`
/// renames one to, or `Pool<Postgres>`.
fn type_mentions(b: &[char], types: &BTreeSet<String>) -> Vec<(usize, usize)> {
    let words = idents(b);
    let mut types = types.clone();
    for w in words.windows(3) {
        if w[1].2 == "as" && types.contains(&w[0].2) && b[w[0].1..w[1].0].iter().all(|c| *c == ' ')
        {
            types.insert(w[2].2.clone());
        }
    }
    words
        .into_iter()
        .filter(|(_, end, word)| {
            let generics: String = b[*end..].iter().take(32).collect();
            types.contains(word)
                || (word == "Pool"
                    && generics
                        .trim_start_matches("::")
                        .strip_prefix('<')
                        .and_then(|g| g.split('>').next())
                        .is_some_and(|g| g.trim().ends_with("Postgres")))
        })
        .map(|(start, end, _)| (start, end))
        .collect()
}

/// The statement or item text before `at`.
fn head(b: &[char], at: usize) -> String {
    let start = b[..at]
        .iter()
        .rposition(|c| matches!(c, ';' | '{' | '}'))
        .map_or(0, |p| p + 1);
    b[start..at].iter().collect()
}

/// The names bound by the parameter or field whose type is mentioned at `at`,
/// where the list that holds it opens at `open`.
fn declared(b: &[char], open: usize, at: usize) -> Vec<String> {
    let mut depth = 0i32;
    let mut start = open + 1;
    for (k, c) in b.iter().enumerate().take(at).skip(open + 1) {
        match c {
            '(' | '[' | '<' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '>' if b[k - 1] != '-' => depth -= 1,
            ',' if depth == 0 => start = k + 1,
            _ => {}
        }
    }
    let mut end = start;
    while end < at && (b[end] != ':' || b[end + 1] == ':' || b[end - 1] == ':') {
        end += 1;
    }
    if end == at {
        return Vec::new();
    }
    idents(&b[start..end])
        .into_iter()
        .map(|(_, _, word)| word)
        .filter(|w| !["mut", "pub", "crate", "ref", "super"].contains(&w.as_str()))
        .filter(|w| w.starts_with(|c: char| c.is_lowercase() || c == '_'))
        .collect()
}

/// The function whose signature (not body) contains `at`.
fn signature(spans: &[FnSpan], at: usize) -> Option<&FnSpan> {
    enclosing(spans, at).filter(|s| at < s.body)
}

/// Where the parameter list of `span` opens.
fn params_open(b: &[char], span: &FnSpan) -> usize {
    let mut depth = 0i32;
    for k in span.extent.0..span.body {
        match b[k] {
            '<' => depth += 1,
            '>' if b[k - 1] != '-' => depth -= 1,
            '(' if depth == 0 => return k,
            _ => {}
        }
    }
    span.body
}

/// `types` and every `type` alias of them in `texts`.
fn with_type_aliases(texts: &[Vec<char>], types: &[&str]) -> BTreeSet<String> {
    let mut types: BTreeSet<String> = types.iter().map(|t| (*t).to_string()).collect();
    // Until a pass adds nothing: a rename may itself be renamed.
    loop {
        let known = types.len();
        for b in texts {
            for (at, _) in type_mentions(b, &types) {
                let item = head(b, at);
                if let Some(rest) = item.split("type ").nth(1).filter(|r| r.contains('=')) {
                    let name: String = rest.chars().take_while(|c| is_ident(*c)).collect();
                    types.insert(name);
                }
            }
        }
        if types.len() == known {
            return types;
        }
    }
}

/// Whether the type mentioned at `at` is in what `span` returns.
fn is_returned(b: &[char], span: &FnSpan, at: usize) -> bool {
    at < span.body && at > call_end(b, params_open(b, span))
}

fn names(tree: &[(String, String)]) -> Names {
    let texts: Vec<Vec<char>> = tree.iter().map(|(_, src)| blanked(src)).collect();
    let types = with_type_aliases(&texts, &["PgPool", "PgPoolOptions"]);
    let mut fields = BTreeSet::new();
    let mut fns: BTreeSet<String> = POOL_FNS.iter().map(|f| (*f).to_string()).collect();
    for b in &texts {
        let spans = fn_spans(b);
        for (at, _) in type_mentions(b, &types) {
            if let Some(span) = signature(&spans, at) {
                if is_returned(b, span, at) {
                    fns.insert(span.name.clone());
                }
            } else if enclosing(&spans, at).is_none() {
                let open = opener(b, 0, at);
                let of_struct = open.is_some_and(|o| {
                    let item = head(b, o);
                    matches!(b[o], '{') && item.split_whitespace().any(|w| w == "struct")
                });
                if let Some(open) = open.filter(|_| of_struct) {
                    fields.extend(declared(b, open, at));
                }
            }
        }
    }
    let mut names = Names { types, fields, fns };
    add_connection_fns(tree, &texts, &mut names);
    names
}

/// Add to `names.fns` each function that returns a connection or a transaction
/// and has a site of a raw pool in its body. One that returns a stamped
/// transaction has none, and its callers are no sites.
fn add_connection_fns(tree: &[(String, String)], texts: &[Vec<char>], names: &mut Names) {
    let connections = ["PoolConnection", "Transaction", "PgTransaction"];
    let connections = with_type_aliases(texts, &connections);
    let mut returning = Vec::new();
    for ((rel, _), b) in tree.iter().zip(texts) {
        let mentions = type_mentions(b, &connections);
        if mentions.is_empty() {
            continue;
        }
        for span in fn_spans(b) {
            if mentions.iter().any(|(at, _)| is_returned(b, &span, *at)) {
                returning.push((rel, b, span));
            }
        }
    }
    // Until a pass adds nothing: a helper may return another's connection.
    loop {
        let known = names.fns.len();
        for (rel, b, span) in &returning {
            let spans = fn_spans(b);
            let mut sites = state_pool_sites(b, &spans);
            sites.extend(other_sites(rel, b, &spans, names));
            if sites.range(span.body..span.extent.1).next().is_some() {
                names.fns.insert(span.name.clone());
            }
        }
        if names.fns.len() == known {
            return;
        }
    }
}

/// The bracket that is open at `at`, not looking further back than `from`.
fn opener(b: &[char], from: usize, at: usize) -> Option<usize> {
    let mut depth = 0i32;
    (from..at).rev().find(|k| {
        match b[*k] {
            ')' | ']' | '}' => depth += 1,
            '(' | '[' | '{' => depth -= 1,
            _ => {}
        }
        depth < 0
    })
}

/// The sites of one file that the register's own scan does not count. In
/// `src/bin/` that scan does not run, so its sites are listed here too.
fn other_sites(rel: &str, b: &[char], spans: &[FnSpan], names: &Names) -> BTreeMap<usize, usize> {
    let counted = state_pool_sites(b, spans);
    let mut work: Vec<(usize, usize)> = Vec::new();
    for (at, end) in type_mentions(b, &names.types) {
        let Some(span) = enclosing(spans, at) else {
            continue;
        };
        if at > span.body {
            // `PgPool::connect(..)`: the path and its call are one site.
            let mut end = end;
            while b[end..].starts_with(&[':', ':']) && b.get(end + 2).is_some_and(|c| is_ident(*c))
            {
                end += 2;
                while is_ident(b[end]) {
                    end += 1;
                }
            }
            work.push((at, call_end(b, end)));
            continue;
        }
        let open = params_open(b, span);
        if at > call_end(b, open) {
            continue;
        }
        for name in declared(b, open, at) {
            let name: Vec<char> = name.chars().collect();
            for k in span.body..span.extent.1 {
                let end = k + name.len();
                let label = b.get(end) == Some(&':') && b.get(end + 1) != Some(&':');
                if ident_at(b, k, &name) && b[k - 1] != '.' && !label {
                    work.push((k, end));
                }
            }
        }
    }
    for (at, end, word) in idents(b) {
        let previous = before(b, at);
        let is_call = b.get(end) == Some(&'(');
        let defined = head(b, at).trim_end().ends_with("fn");
        if is_call && !defined && names.fns.contains(&word) {
            work.push((at, call_end(b, end)));
        } else if !is_call
            && names.fields.contains(&word)
            && previous.is_some_and(|p| b[p] == '.' && b[p - 1] != '.')
        {
            work.push((at, end));
        }
    }
    let mut sites = with_aliases(b, spans, work);
    if rel.starts_with("bin/") {
        sites.extend(counted);
    } else {
        sites.retain(|at, _| !counted.contains_key(at));
    }
    sites
}

/// What the site at `[at, end)` is spent on; see the module's list of words.
/// `src` is the file's own text, for the SQL that `b` has blanked.
fn use_of(b: &[char], src: &[char], spans: &[FnSpan], at: usize, end: usize) -> String {
    let mut k = skip_space(b, end);
    while matches!(b.get(k), Some('.' | '?')) {
        if b[k] == '?' {
            k = skip_space(b, k + 1);
            continue;
        }
        let start = skip_space(b, k + 1);
        let word: String = b[start..].iter().take_while(|c| is_ident(**c)).collect();
        let after = start + word.len();
        if !["clone", "as_ref", "await"].contains(&word.as_str()) {
            return format!(".{word}");
        }
        k = skip_space(b, call_end(b, after));
    }
    if alias_bound(b, at, end).is_some() {
        return "let".to_string();
    }
    let Some(span) = enclosing(spans, at) else {
        return "item".to_string();
    };
    if at < span.body {
        return "param".to_string();
    }
    let mut inside = at;
    while let Some(open) = opener(b, span.body, inside) {
        inside = open;
        // A statement of its own inside a block that is an argument.
        if b[open] == '{' {
            let name = before(b, open).map_or(String::new(), |p| word_ending(b, p + 1));
            let literal = name.starts_with(char::is_uppercase);
            return if literal {
                format!("{name} {{}}")
            } else {
                "expr".into()
            };
        }
        if b[open] == '[' {
            continue;
        }
        let callee = callee(b, open);
        match callee.as_str() {
            // Grouping, a tuple, a macro, or a wrapper that keeps the pool.
            "" | "Some" | "Ok" | "Arc::new" | "Box::new" | "if" | "match" | "in" => {}
            ".execute" | ".execute_many" | ".fetch" | ".fetch_all" | ".fetch_many"
            | ".fetch_one" | ".fetch_optional" => {
                return format!("{callee}({})", statement(b, src, span, open));
            }
            _ => return callee,
        }
    }
    "expr".to_string()
}

/// The identifier that ends at `end`.
fn word_ending(b: &[char], end: usize) -> String {
    let start = b[..end]
        .iter()
        .rposition(|c| !is_ident(*c))
        .map_or(0, |p| p + 1);
    b[start..end].iter().collect()
}

/// The path or method called by the list that opens at `open`, without
/// generics; empty when nothing is called there.
fn callee(b: &[char], open: usize) -> String {
    let mut out: Vec<char> = Vec::new();
    let mut k = open;
    while k > 0 {
        if b[k - 1] == '>' {
            let mut depth = 0i32;
            while k > 0 {
                k -= 1;
                match b[k] {
                    '>' if b[k - 1] != '-' => depth += 1,
                    '<' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
            }
            while k > 0 && b[k - 1] == ':' {
                k -= 1;
            }
            continue;
        }
        if !is_ident(b[k - 1]) && b[k - 1] != ':' {
            break;
        }
        k -= 1;
        out.push(b[k]);
    }
    if out.is_empty() {
        return String::new();
    }
    if before(b, k).is_some_and(|p| b[p] == '.') {
        out.push('.');
    }
    out.iter().rev().collect()
}

/// The statement a `.fetch_*(` or `.execute(` list at `open` runs: the one the
/// nearest `query*(` before it builds, in the same function.
fn statement(b: &[char], src: &[char], span: &FnSpan, open: usize) -> String {
    let built = idents(&b[span.body..open])
        .into_iter()
        .rev()
        .find(|(_, _, w)| w.starts_with("query") || w == "raw_sql");
    let Some((_, end, _)) = built else {
        return "?".to_string();
    };
    let Some(list) = (span.body + end..open).find(|k| b[*k] == '(') else {
        return "?".to_string();
    };
    let argument = skip_space(b, list + 1);
    let stop = call_end(b, list) - 1;
    match (argument..stop).find(|k| b[*k] == '"') {
        Some(quote) => sql_head(&src[quote + 1..stop].iter().collect::<String>()),
        None => {
            let name: String = b[argument..stop]
                .iter()
                .filter(|c| is_ident(**c) || matches!(c, ':' | '.'))
                .collect();
            named_sql(b, src, (span.body, open), &name).unwrap_or(name)
        }
    }
}

/// The statement `name` stands for at the end of `within` (a function's body up
/// to the use): the last `let` of it there, else a constant of this file.
fn named_sql(b: &[char], src: &[char], within: (usize, usize), name: &str) -> Option<String> {
    let words = idents(b);
    let mut named = words.windows(2).filter(|w| w[1].2 == name);
    let local = named
        .clone()
        .rfind(|w| w[0].2 == "let" && within.0 <= w[0].0 && w[1].1 <= within.1);
    let defined =
        local.or_else(|| named.find(|w| ["const", "static"].contains(&w[0].2.as_str())))?;
    let from = defined[1].1;
    let stop = (from..b.len()).find(|k| b[*k] == ';')?;
    let quote = (from..stop).find(|k| b[*k] == '"')?;
    Some(sql_head(&src[quote + 1..stop].iter().collect::<String>()))
}

/// `INSERT INTO t, UPDATE u` of a statement that writes; `SELECT` and the
/// first thing it reads from (or calls) of one that does not.
fn sql_head(sql: &str) -> String {
    let words: Vec<String> = sql
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '"' | '\\' | ';' | '#'))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    let upper: Vec<String> = words.iter().map(|w| w.to_uppercase()).collect();
    let at = |k: usize| upper.get(k).map_or("", String::as_str);
    let word = |k: usize| words.get(k).map_or("", String::as_str);
    let mut writes = Vec::new();
    for k in 0..words.len() {
        match (at(k), at(k + 1)) {
            ("INSERT", "INTO") | ("DELETE", "FROM") | ("MERGE", "INTO") => {
                writes.push(format!("{} {} {}", at(k), at(k + 1), word(k + 2)));
            }
            ("UPDATE", next) if !["", "SET", "OF", "SKIP", "NOWAIT"].contains(&next) => {
                writes.push(format!("UPDATE {}", word(k + 1)));
            }
            _ => {}
        }
    }
    if !writes.is_empty() {
        return writes.join(", ");
    }
    let from = upper.iter().position(|w| w == "FROM").map(|k| k + 1);
    format!("{} {}", at(0), word(from.unwrap_or(1)))
}

/// `(file, function) -> uses`, each use once with its count.
fn collect(
    rel: &str,
    src: &str,
    sites_of: impl Fn(&[char], &[FnSpan]) -> BTreeMap<usize, usize>,
    found: &mut Uses,
) {
    let b = blanked(src);
    let original: Vec<char> = src.chars().collect();
    let spans = fn_spans(&b);
    let mut uses: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for (at, end) in sites_of(&b, &spans) {
        let name = enclosing(&spans, at).map_or("<item>", |s| s.name.as_str());
        let of = use_of(&b, &original, &spans, at, end);
        *uses.entry(name.into()).or_default().entry(of).or_insert(0) += 1;
    }
    for (name, uses) in uses {
        let list: Vec<String> = uses
            .iter()
            .map(|(u, n)| {
                if *n == 1 {
                    u.clone()
                } else {
                    format!("{u} x{n}")
                }
            })
            .collect();
        found.insert((rel.to_string(), name), list.join("; "));
    }
}

fn spent(tree: &[(String, String)]) -> Uses {
    let mut found = Uses::new();
    for (rel, src) in tree {
        collect(rel, src, state_pool_sites, &mut found);
    }
    found
}

fn other_pools(tree: &[(String, String)]) -> Uses {
    let names = names(tree);
    let mut found = Uses::new();
    for (rel, src) in tree {
        let sites = |b: &[char], spans: &[FnSpan]| other_sites(rel, b, spans, &names);
        collect(rel, src, sites, &mut found);
    }
    found
}

/// The sites a list of uses stands for.
fn sites_in(uses: &str) -> usize {
    uses.split("; ")
        .map(|u| {
            u.rsplit_once(" x")
                .and_then(|(_, n)| n.parse::<usize>().ok())
                .unwrap_or(1)
        })
        .sum()
}

/// Every difference between `measured` and `recorded`, each with the row that
/// would record what was measured.
fn uses_differ(measured: &Uses, recorded: &Uses) -> Vec<String> {
    let mut out = Vec::new();
    for ((file, func), uses) in measured {
        match recorded.get(&(file.clone(), func.clone())) {
            Some(r) if r == uses => {}
            Some(r) => out.push(format!(
                "CHANGED {file}::{func}\n      recorded {r:?}\n      measured {uses:?} ({} sites)",
                sites_in(uses)
            )),
            None => out.push(format!(
                "NEW {file}::{func} = {uses:?} ({} sites)",
                sites_in(uses)
            )),
        }
    }
    for (file, func) in recorded.keys() {
        if !measured.contains_key(&(file.clone(), func.clone())) {
            out.push(format!("GONE {file}::{func}"));
        }
    }
    out
}

fn recorded_spent() -> Uses {
    SPENT
        .iter()
        .map(|(f, n, u)| (((*f).into(), (*n).into()), (*u).into()))
        .collect()
}

fn recorded_other_pools() -> Uses {
    OTHER_POOLS
        .iter()
        .map(|(f, n, _, u, _, _)| (((*f).into(), (*n).into()), (*u).into()))
        .collect()
}

/// **The lint, by use.** Each registered site is spent on what is recorded.
#[test]
fn every_registered_site_is_spent_as_recorded() {
    let found = uses_differ(&spent(&sources()), &recorded_spent());
    assert!(
        found.is_empty(),
        "\nWhat epigraph-api's functions do with the raw pool changed:\n  {}\n\n\
         A new write belongs on `AppState::write_as`, a new read on `AppState::read_as`. When \
         the use must stay raw, check that the function's class and reason in REGISTER are \
         still true, then record it in SPENT.\n",
        found.join("\n  ")
    );
}

/// **The lint, for every other pool.**
#[test]
fn every_other_pool_is_registered_with_its_uses() {
    let found = uses_differ(&other_pools(&all_sources()), &recorded_other_pools());
    assert!(
        found.is_empty(),
        "\nThe uses of a pool that is not `AppState`'s changed:\n  {}\n\n\
         A handler's helper takes `&mut PgConnection` from a stamped transaction, not a pool.\n\
         * NEW, or CHANGED upward: stamp it. Only when it cannot be stamped, add or edit its row \
           in OTHER_POOLS with a true class and reason, and see OTHER_POOLS_HIGH_WATER, which \
           moves with the rows and is the maintainer's to raise.\n\
         * CHANGED at the same count: check the class and the reason, then record the new use.\n\
         * CHANGED downward / GONE: lower or delete the row, and lower OTHER_POOLS_HIGH_WATER.\n",
        found.join("\n  ")
    );
}

#[test]
fn the_other_pools_only_shrink_and_every_row_says_why() {
    let total: usize = OTHER_POOLS.iter().map(|(_, _, n, _, _, _)| *n).sum();
    assert_eq!(
        total, OTHER_POOLS_HIGH_WATER,
        "OTHER_POOLS_HIGH_WATER is the sum of the rows. Lower it with them; to raise it, say in \
         the pull request why the new site cannot be stamped and get the maintainer's approval"
    );
    let handlers = mutating_handlers(&all_sources());
    for (file, func, count, uses, class, reason) in OTHER_POOLS {
        assert_eq!(
            *count,
            sites_in(uses),
            "{file}::{func}: the count of {uses:?}"
        );
        assert!(
            reason.len() >= 16,
            "{file}::{func} needs a reason: {reason}"
        );
        assert!(
            *class != Class::ToConvert,
            "{file}::{func}: convert a write to a table with row security; do not register it"
        );
        assert!(
            *class != ReadOnly || !handlers.contains(*func),
            "{file}::{func} is routed under a mutating method but registered ReadOnly"
        );
    }
    assert_eq!(
        recorded_other_pools().len(),
        OTHER_POOLS.len(),
        "a row twice"
    );
    assert_eq!(recorded_spent().len(), SPENT.len(), "a row twice");
}

/// The two tables describe the same functions and the same number of sites.
#[test]
fn every_row_of_the_register_has_its_uses() {
    let uses = recorded_spent();
    assert_eq!(uses.len(), REGISTER.len());
    for (file, func, count, _, _) in REGISTER {
        let listed = uses.get(&((*file).into(), (*func).into()));
        assert_eq!(
            listed.map(|u| sites_in(u)),
            Some(*count),
            "{file}::{func}: {listed:?}"
        );
    }
}

/// The file `rel` of the real tree, alone.
fn real_file(rel: &str) -> Vec<(String, String)> {
    let mut tree = sources();
    tree.retain(|(r, _)| r == rel);
    assert_eq!(tree.len(), 1, "{rel}");
    tree
}

/// A write put where a registered read was: the count holds and the use does
/// not, for a repository call, for the SQL of a statement, and for the method
/// called on the pool.
#[test]
fn a_read_traded_for_a_write_is_reported() {
    for (rel, func, from, to) in [
        (
            "routes/claims.rs",
            "create_claim_core",
            "AgentRepository::get_by_id(",
            "AgentRepository::update(",
        ),
        (
            "tenancy_gauge.rs",
            "sample_canary",
            "SELECT current_user",
            "UPDATE claims SET truth_value = 0 RETURNING",
        ),
        (
            "routes/elevate.rs",
            "ceremony_conn",
            ".acquire()",
            ".begin()",
        ),
    ] {
        let real = real_file(rel);
        let mut tree = real.clone();
        let src = &mut tree[0].1;
        let start = src.find(&format!("fn {func}(")).expect(func);
        let at = start + src[start..].find(from).expect(from);
        src.replace_range(at..at + from.len(), to);
        assert_eq!(
            super::measure(&tree),
            super::measure(&real),
            "{func}: the same sites, so only the uses can tell"
        );
        let found = uses_differ(&spent(&tree), &spent(&real));
        assert!(
            found.len() == 1 && found[0].starts_with(&format!("CHANGED {rel}::{func}\n")),
            "{func}: {found:?}"
        );
    }
}

/// Each way to hold a pool that is not `AppState`'s, planted in a file of its
/// own, is reported by name in [`OTHER_POOLS`]'s scan and by it alone.
#[test]
fn a_planted_pool_is_reported() {
    let planted = |rel: &str, text: &str| vec![(rel.to_string(), text.to_string())];
    let report = |rel, text| uses_differ(&other_pools(&planted(rel, text)), &Uses::new());
    for (how, rel, text, want) in [
        (
            "a parameter",
            "routes/planted.rs",
            "async fn log(pool: &sqlx::PgPool, n: i32) {\n\
             sqlx::query(\"INSERT INTO claims (n) VALUES ($1)\").bind(n).execute(pool).await;\n}\n",
            "NEW routes/planted.rs::log = \".execute(INSERT INTO claims)\" (1 sites)",
        ),
        (
            "a parameter by its long name, through a transaction",
            "routes/planted.rs",
            "async fn log<'a>(who: Uuid, db: &'a sqlx::Pool<sqlx::Postgres>) -> Result<(), E> {\n\
             let mut tx = db.begin().await?;\n Repo::update(&mut *tx, who).await\n}\n",
            "NEW routes/planted.rs::log = \".begin; Repo::update\" (2 sites)",
        ),
        (
            "an extractor pattern",
            "routes/planted.rs",
            "async fn log(State(db): State<PgPool>) { Repo::update(&db).await }\n",
            "NEW routes/planted.rs::log = \"Repo::update\" (1 sites)",
        ),
        (
            "a renamed type",
            "routes/planted.rs",
            "use sqlx::PgPool as Db;\nasync fn log(db: &Db) { Repo::update(db).await }\n",
            "NEW routes/planted.rs::log = \"Repo::update\" (1 sites)",
        ),
        (
            "a struct field",
            "routes/planted.rs",
            "struct W { n: i32, store_db: PgPool }\n\
             impl W { async fn log(&self) { Repo::update(&self.store_db).await } }\n",
            "NEW routes/planted.rs::log = \"Repo::update\" (1 sites)",
        ),
        (
            "a pool opened on the spot",
            "routes/planted.rs",
            "async fn log(url: &str) {\n let p = sqlx::PgPool::connect(url).await?;\n\
             Repo::update(&p).await\n}\n",
            "NEW routes/planted.rs::log = \"Repo::update; let\" (2 sites)",
        ),
        (
            "a constructor of the database crate",
            "routes/planted.rs",
            "async fn log(url: &str) {\n let p = epigraph_db::create_pool(url).await?;\n\
             Repo::update(&p).await\n}\n",
            "NEW routes/planted.rs::log = \"Repo::update; let\" (2 sites)",
        ),
        (
            "a binary",
            "bin/planted.rs",
            "async fn main() { Repo::update(&state.db_pool).await; go(scoped.inner()).await }\n",
            "NEW bin/planted.rs::main = \"Repo::update; go\" (2 sites)",
        ),
    ] {
        assert_eq!(report(rel, text), [want], "{how}");
        assert!(
            rel.starts_with("bin/") || super::measure(&planted(rel, text)).is_empty(),
            "{how}: a site is in one of the two registers"
        );
    }
    let accessor = report(
        "routes/planted.rs",
        "impl AppState { fn raw(&self) -> &PgPool { &self.db_pool } }\n\
         async fn log(state: &AppState) { Repo::update(state.raw()).await }\n",
    );
    assert_eq!(
        accessor,
        ["NEW routes/planted.rs::log = \"Repo::update\" (1 sites)"],
        "the caller of an accessor; the accessor names the field and is the register's"
    );
}

/// SQL bound to a name is read where the use sees it: each function's own
/// `let`, the latest one, then a constant of the file; never another
/// function's `let`.
#[test]
fn named_sql_is_the_functions_own() {
    let file = r#"
const Q: &str = "DELETE FROM c";
fn first(s: &S) { let sql = "SELECT a FROM t"; sqlx::query(sql).execute(&s.db_pool) }
fn second(s: &S) { let sql = "DELETE FROM u"; sqlx::query(sql).execute(&s.db_pool) }
fn twice(s: &S) { let sql = "SELECT 1"; let sql = "UPDATE v SET a = 1"; sqlx::query(sql).execute(&s.db_pool) }
fn passed(s: &S, sql: &str) { sqlx::query(sql).execute(&s.db_pool) }
fn constant(s: &S) { sqlx::query(Q).execute(&s.db_pool) }
"#;
    let mut found = Uses::new();
    collect("f.rs", file, state_pool_sites, &mut found);
    let got: Vec<(&str, &str)> = found
        .iter()
        .map(|((_, f), u)| (f.as_str(), u.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("constant", ".execute(DELETE FROM c)"),
            ("first", ".execute(SELECT t)"),
            ("passed", ".execute(sql)"),
            ("second", ".execute(DELETE FROM u)"),
            ("twice", ".execute(UPDATE v)"),
        ]
    );
}

/// A connection or transaction that a helper took from a raw pool is a site at
/// the helper's caller, through a second helper and a renamed type too, and a
/// read on it traded for a write is reported. One a helper took from anything
/// else is not.
#[test]
fn a_connection_from_a_helper_is_its_callers_site() {
    let file = r"
type Conn = sqlx::pool::PoolConnection<sqlx::Postgres>;
async fn raw(s: &S) -> Result<Conn, E> { s.db_pool.acquire().await }
async fn again(s: &S) -> Result<Conn, E> { raw(s).await }
async fn of_param(pool: &PgPool) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, E> {
    pool.begin().await
}
async fn stamped(s: &S) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, E> {
    s.scoped.begin_as(&s.viewer).await
}
async fn caller(s: &S) {
    let mut conn = match again(s).await { Ok(c) => c, Err(e) => return e };
    Repo::read(&mut conn).await
}
async fn in_tx(s: &S) { let mut tx = of_param(&s.other).await?; Repo::update(&mut tx).await }
async fn fine(s: &S) { let mut tx = stamped(s).await?; Repo::update(&mut tx).await }
";
    let uses = |text: &str| {
        let found = other_pools(&[("f.rs".to_string(), text.to_string())]);
        let short = |((_, f), u): ((String, String), String)| (f, u);
        found.into_iter().map(short).collect::<BTreeMap<_, _>>()
    };
    let found = uses(file);
    let got: Vec<(&str, &str)> = found.iter().map(|(f, u)| (&**f, &**u)).collect();
    assert_eq!(
        got,
        [
            ("again", "expr"),
            ("caller", "Repo::read; let"),
            ("in_tx", "Repo::update; let"),
            ("of_param", ".begin"),
        ]
    );
    let traded = uses(&file.replace("Repo::read", "Repo::delete"));
    assert_eq!(traded["caller"], "Repo::delete; let");
}

/// The words for a use, on one line of source each.
#[test]
fn the_words_of_a_use_are_calibrated() {
    for (body, want) in [
        ("Repo::list(&s.db_pool, 1).await", "Repo::list"),
        ("Repo::<T>::list(&s.db_pool, f(1)).await", "Repo::list"),
        ("s.repo.list(Some(&s.db_pool))", ".list"),
        ("let p = s.db_pool.clone();", "let"),
        ("let p = s.db_pool.acquire().await?;", ".acquire"),
        ("S { db_pool: p }", "S {}"),
        ("sqlx::query(\"SELECT a FROM t FOR UPDATE\").fetch_one(&s.db_pool)", ".fetch_one(SELECT t)"),
        ("sqlx::query_scalar::<_, X>(\"SELECT do_it($1)\").fetch_one(&s.db_pool)", ".fetch_one(SELECT do_it)"),
        ("sqlx::query(r#\"INSERT INTO t (a) VALUES (1) ON CONFLICT DO UPDATE SET a = 2\"#).execute(&s.db_pool)", ".execute(INSERT INTO t)"),
        ("sqlx::query(\"WITH x AS (DELETE FROM t RETURNING 1) UPDATE u SET a = 1\").execute(&s.db_pool)", ".execute(DELETE FROM t, UPDATE u)"),
        ("let q = \"DELETE FROM t\"; sqlx::query(q).execute(&s.db_pool)", ".execute(DELETE FROM t)"),
        ("sqlx::query(sql::PUT_IT).bind(1).execute(&s.db_pool)", ".execute(sql::PUT_IT)"),
    ] {
        let mut found = Uses::new();
        collect("f.rs", &format!("fn f(s: &S) {{ {body} }}"), state_pool_sites, &mut found);
        let got: Vec<&str> = found.values().map(String::as_str).collect();
        assert_eq!(got, [want], "{body}");
    }
}
