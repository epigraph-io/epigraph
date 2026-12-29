//! Every non-GET route in the `db` router names its scope, or names why it
//! has none (backlog f00d75ab).
//!
//! # Why this file exists
//!
//! Bearer authentication is a router layer; scope is not. A handler that took
//! `State` and a body and nothing else was reachable by any valid bearer, a
//! `claims:read` token included, and about thirty write routes were exactly
//! that until the same branch gated them. Nothing noticed, because the
//! property "this write checks a scope" lives in each handler's source and no
//! test enumerated the route table against it.
//!
//! # What it checks
//!
//! * [`every_non_get_route_is_registered_exactly`]: the set of handlers behind
//!   a `post`/`put`/`patch`/`delete` in `routes/mod.rs`'s `db`
//!   `create_router_with_extensions` equals [`ROUTE_GATES`], in both
//!   directions. A new write route fails until it is given a [`Gate`]; a
//!   deleted one fails until its entry goes.
//! * [`every_scoped_route_checks_its_scope`]: for a [`Gate::Scope`] entry, the
//!   handler's `db` definition shows the scope, either as a `RequireScope*`
//!   extractor in its signature or as the scope literal inside a
//!   `check_scopes(` / `has_scope(` call's arguments. For [`Gate::Via`], the handler calls
//!   the named helper and the helper's body shows the scope that way.
//! * [`every_exemption_says_why`]: a [`Gate::Exempt`] carries a reason.
//! * [`no_source_builds_a_scope_extractor_unchecked`]: outside test modules, a
//!   `RequireScope*` extractor is only extracted, or built with its `check`.
//! * [`no_handler_makes_a_scope_extractor_optional`]: no `RequireScope*`
//!   extractor sits inside an `Option<..>` or `Result<..>`, on any route. axum
//!   turns the extractor's refusal into a `None` or an `Err` there and runs the
//!   handler.
//! * [`every_mcp_twin_row_matches_its_route`]: for each route, GET or not, that
//!   the MCP tool parity table names as a tool's twin
//!   (`epigraph-mcp/tests/support/scope_twins.rs`, backlog 1393e60b), the
//!   route exists and its handler refuses without exactly the scopes the
//!   table says, for every caller ([`needs_of`]).
//! * [`the_scope_evidence_scanner_is_not_vacuous`]: calibration. A handler
//!   with no gate yields no evidence; each accepted spelling yields its scope.
//!
//! # What it does not check
//!
//! The `not(feature = "db")` router (a stub build with no database) and
//! routes added by an embedder through `extensions` (whose scope checks the
//! extension contract makes the embedder's own job). It proves that a scope is
//! CHECKED, not that the check is the right one for the route: the table says
//! which scope, and a reviewer reads the table. Like `viewer_route_table_lint`,
//! it is a source lint because axum erases handler signatures at registration.

mod lint_text;

use lint_text::strip_comments;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// How a write route is authorized.
#[derive(Debug, Clone, Copy)]
enum Gate {
    /// The handler itself checks this scope.
    Scope(&'static str),
    /// The handler calls `helper`, a function in the same file that checks
    /// this scope.
    Via(&'static str, &'static str),
    /// No scope, for the stated reason.
    Exempt(&'static str),
}

use Gate::{Exempt, Scope, Via};

const READ_ONLY_POST: &str =
    "a read shaped as POST: the body is a query, the handler writes nothing and its reads are \
     viewer-filtered";
const OAUTH: &str =
    "OAuth protocol endpoint: authenticated by the protocol's own client or user credential, \
     before any bearer exists";
const ELEVATE_CEREMONY: &str =
    "elevation ceremony step: authenticated by its own WebAuthn ticket or challenge state";
const INSTANCE_ADMIN: &str =
    "privatization: authorized by instance-admin authority over the target group \
     (`require_instance_admin_for_group` / `require_plan_authority`), a membership check \
     stronger than any token scope";

/// Every handler behind a non-GET route of the `db` router, and its gate.
/// Keyed by the handler path exactly as `routes/mod.rs` spells it.
const ROUTE_GATES: &[(&str, Gate)] = &[
    ("activities::complete_activity", Scope("claims:write")),
    ("activities::create_activity", Scope("claims:write")),
    ("admin::approve_client", Scope("clients:admin")),
    ("admin::register_entity_type", Scope("entity-types:write")),
    (
        "admin_acts::propose_act",
        Exempt(
            "proposes an operator act that writes nothing until an operator confirms it with a \
             WebAuthn ceremony; the MCP twin `propose_admin_act` is claims:read",
        ),
    ),
    ("agent_keys::revoke_agent_key", Scope("agents:write")),
    ("agent_keys::rotate_agent_key", Scope("agents:write")),
    ("agents::create_agent", Scope("agents:write")),
    ("agents::update_agent", Scope("agents:write")),
    // Migration 371 (backlog 9e24553e): the identity-link admin routes.
    ("agents::link_agent_identity", Scope("claims:admin")),
    ("agents::unlink_agent_identity", Scope("claims:admin")),
    // Migration 556: the author name correction.
    ("agents::correct_author_name", Scope("claims:admin")),
    // Writes nothing, but spends the server's LLM credential on the caller's
    // prompt (backlog f2973ec9).
    ("analyze::unconstrained_analysis", Scope("claims:admin")),
    ("assess::assess_claim", Scope("claims:write")),
    ("bba_retract::retract_bba", Scope("evidence:write")),
    ("bba_retract::unretract_bba", Scope("evidence:write")),
    ("belief::conflict_batch", Exempt(READ_ONLY_POST)),
    ("belief::create_frame", Scope("claims:write")),
    ("belief::refine_frame", Scope("claims:write")),
    ("belief::submit_evidence", Scope("evidence:write")),
    ("challenge::resolve_challenge", Scope("claims:write")),
    ("challenge::submit_challenge", Scope("claims:write")),
    ("challenge::withdraw_challenge", Scope("claims:write")),
    ("candidates::decide_claims", Scope("claims:write")),
    ("candidates::decide_edges", Scope("edges:write")),
    (
        "claim_visibility::narrow_claims",
        Via("claims:write", "require_write"),
    ),
    (
        "claim_visibility::publicize_claims",
        Via("claims:write", "require_write"),
    ),
    (
        "claim_visibility::set_agent_default_group",
        Via("claims:write", "require_write"),
    ),
    (
        "claim_visibility::set_default_group",
        Via("claims:write", "require_write"),
    ),
    (
        "claim_visibility::share_claims_with_team",
        Via("claims:write", "require_write"),
    ),
    (
        "claims::create_claim",
        Via("claims:write", "create_claim_core"),
    ),
    (
        "claims::stage_candidate_claim",
        Via("claims:write", "create_claim_core"),
    ),
    ("claims::patch_claim", Scope("claims:write")),
    ("claims::update_claim", Scope("claims:write")),
    ("claims::update_labels", Scope("claims:write")),
    ("claims_batch_get::batch_get_claims", Exempt(READ_ONLY_POST)),
    ("clusters::build_from_bridges", Scope("claims:admin")),
    ("community::add_member", Scope("groups:admin")),
    ("community::create_community", Scope("groups:write")),
    ("community::remove_member", Scope("groups:admin")),
    // Its reads run on the caller's stamped connection, viewer-spliced
    // (backlog 52b96600); it was the one `state.db_pool` read listed here.
    ("computation::compose_subgraphs", Exempt(READ_ONLY_POST)),
    (
        "computation::propagate_beliefs",
        Exempt(
            "a read unless `apply_updates: true`; only that write arm checks claims:write (in \
             the body, so a claims:read token still runs the read-only diagnostic), and it is \
             also refused unless the server runs with BP apply on",
        ),
    ),
    ("computation::sheaf_reconcile", Exempt(READ_ONLY_POST)),
    ("conflicts::classify_conflict", Exempt(READ_ONLY_POST)),
    ("conflicts::resolve_conflict", Scope("claims:admin")),
    ("conflicts::store_counterfactuals", Scope("claims:write")),
    ("context::create_context", Scope("claims:admin")),
    ("conventions::forget_convention", Scope("claims:admin")),
    ("conventions::learn_convention", Scope("claims:admin")),
    ("conventions::share_skill", Scope("claims:write")),
    ("crate::oauth::auth_url_endpoint", Exempt(OAUTH)),
    ("crate::oauth::consent_endpoint", Exempt(OAUTH)),
    ("crate::oauth::exchange_endpoint", Exempt(OAUTH)),
    ("crate::oauth::introspect_endpoint", Exempt(OAUTH)),
    ("crate::oauth::register_endpoint", Exempt(OAUTH)),
    ("crate::oauth::revoke_endpoint", Exempt(OAUTH)),
    ("crate::oauth::token_endpoint", Exempt(OAUTH)),
    ("countersign::countersign_authorship", Scope("claims:write")),
    ("cross_source::decide_candidate", Scope("claims:write")),
    ("crud::assign_claim_to_frame", Scope("claims:admin")),
    ("crud::assign_unthemed", Scope("claims:admin")),
    ("crud::create_analysis", Scope("claims:write")),
    ("crud::create_evidence", Scope("evidence:write")),
    ("crud::create_reasoning_trace", Scope("claims:write")),
    ("crud::create_theme_with_centroid", Scope("claims:admin")),
    ("crud::reassign_claim", Scope("claims:admin")),
    ("crud::recompute_centroids", Scope("claims:admin")),
    ("crud::update_evidence", Scope("evidence:write")),
    ("crud::upsert_cluster", Scope("claims:admin")),
    ("edges::create_edge", Scope("edges:write")),
    ("edges::stage_candidate_edge", Scope("edges:write")),
    ("edges::create_hierarchical_edge", Scope("edges:write")),
    (
        "edges::delete_edge",
        Via("edges:write", "require_edges_write"),
    ),
    (
        "edges::patch_edge",
        Via("edges:write", "require_edges_write"),
    ),
    ("edges::relate_claims", Scope("edges:write")),
    ("elevate::act_assert", Exempt(ELEVATE_CEREMONY)),
    ("elevate::act_challenge", Exempt(ELEVATE_CEREMONY)),
    ("elevate::enroll_anchor_challenge", Exempt(ELEVATE_CEREMONY)),
    ("elevate::enroll_anchor_finish", Exempt(ELEVATE_CEREMONY)),
    ("elevate::enroll_challenge", Exempt(ELEVATE_CEREMONY)),
    ("elevate::enroll_finish", Exempt(ELEVATE_CEREMONY)),
    ("elevate::ticket_assert", Exempt(ELEVATE_CEREMONY)),
    ("elevate::ticket_challenge", Exempt(ELEVATE_CEREMONY)),
    (
        "elevation::create_ticket",
        Exempt(
            "opens an elevation ticket for the caller's own human session (an \
             `UnelevatedViewer` with a refresh family); elevation is granted by the WebAuthn \
             ceremony, not by a scope",
        ),
    ),
    (
        "elevation::end_elevation",
        Exempt("ends the caller's own elevation session; narrows authority, never widens it"),
    ),
    ("embeddings::neighborhood_density", Exempt(READ_ONLY_POST)),
    ("entities::batch_create_mentions", Scope("claims:write")),
    ("entities::batch_create_triples", Scope("claims:write")),
    ("entities::create_entity", Scope("claims:write")),
    ("entities::query_triples", Exempt(READ_ONLY_POST)),
    ("events::create_event", Scope("claims:write")),
    (
        "experiment_loop::add_measurements",
        Via("claims:write", "require_write_scope"),
    ),
    ("experiment_loop::analyze_result", Scope("claims:write")),
    (
        "experiment_loop::create_experiment",
        Via("claims:write", "require_write_scope"),
    ),
    (
        "experiment_loop::start_experiment",
        Via("claims:write", "require_write_scope"),
    ),
    (
        "experiment_loop::submit_results",
        Via("claims:write", "require_write_scope"),
    ),
    ("experiments::add_method", Scope("claims:write")),
    ("experiments::design_experiment", Exempt(READ_ONLY_POST)),
    ("experiments::hypothesize", Exempt(READ_ONLY_POST)),
    ("graph_query::execute_graph_query", Exempt(READ_ONLY_POST)),
    ("groups::add_member", Scope("groups:admin")),
    ("groups::create_group", Scope("groups:write")),
    ("groups::remove_member", Scope("groups:admin")),
    ("groups::rotate_key", Scope("groups:admin")),
    ("hypothesis::create_hypothesis", Scope("claims:write")),
    ("hypothesis::promote_hypothesis", Scope("claims:write")),
    ("ingest::ingest_paper", Scope("claims:admin")),
    // MCP `recall`'s HTTP twin (backlog 371a91aa), with that tool's scope: a
    // read shaped as POST whose one write is the best-effort recall-audit row
    // the tool also writes, stamped with the caller's own principal.
    (
        "mcp_twins::recall",
        Via("claims:read", "require_claims_read"),
    ),
    // MCP `recall_with_context`'s HTTP twin (backlog e4437f4d), likewise.
    (
        "mcp_twins::recall_with_context",
        Via("claims:read", "require_claims_read"),
    ),
    // The HTTP twins of the MCP document ingest writes (backlog fff61b9e),
    // under those tools' scope.
    (
        "mcp_write_twins::ingest_document_inline",
        Scope("claims:write"),
    ),
    (
        "mcp_write_twins::ingest_document_spine",
        Scope("claims:write"),
    ),
    // Pure computation over the body, gated anyway: it is MCP
    // `structure_source`'s HTTP twin and carries that tool's scope.
    (
        "mcp_twins::structure_source",
        Via("claims:read", "require_claims_read"),
    ),
    ("papers::create_paper", Scope("claims:write")),
    ("perspective::create_perspective", Scope("claims:write")),
    ("perspective::set_source_reliability", Scope("claims:write")),
    ("policies::create_challenge", Scope("claims:write")),
    ("privatization::abort_plan", Exempt(INSTANCE_ADMIN)),
    ("privatization::apply_plan", Exempt(INSTANCE_ADMIN)),
    ("privatization::approve_plan", Exempt(INSTANCE_ADMIN)),
    ("privatization::create_plan", Exempt(INSTANCE_ADMIN)),
    ("privatization::revert_plan", Exempt(INSTANCE_ADMIN)),
    ("privatization::seal_commit", Exempt(INSTANCE_ADMIN)),
    ("privatization::unseal_commit", Exempt(INSTANCE_ADMIN)),
    ("provenance::set_provenance", Scope("claims:write")),
    ("reasoning::analyze", Scope("analysis:reasoning")),
    (
        "revoke_signature::revoke_claim_signature",
        Scope("claims:revoke-signature"),
    ),
    // Rulings Docket write path (backlog f717ae8c): team-owned claims.
    ("rulings_record::put_dossier", Scope("claims:write")),
    ("rulings_record::record_ruling", Scope("claims:write")),
    ("runs::create_run", Scope("claims:write")),
    ("runs::revise_run", Scope("claims:write")),
    ("search::semantic_search", Exempt(READ_ONLY_POST)),
    ("sketch_search::sketch_search", Exempt(READ_ONLY_POST)),
    ("submit::submit_packet", Scope("claims:write")),
    // Migration 263: the definer decides which group and which invitation;
    // the scope says the token class may manage groups at all.
    ("team_groups::accept_invitation", Scope("groups:write")),
    ("team_groups::create_team_group", Scope("groups:write")),
    ("team_groups::decline_invitation", Scope("groups:write")),
    ("team_groups::invite_to_group", Scope("groups:write")),
    ("versioning::mark_duplicate", Scope("claims:write")),
    ("versioning::retract_claim", Scope("claims:write")),
    ("versioning::supersede_claim", Scope("claims:write")),
    ("versioning::unmark_duplicate", Scope("claims:write")),
    ("webhooks::delete_webhook", Scope("webhooks:write")),
    ("webhooks::register_webhook", Scope("webhooks:write")),
    ("workflows::add_step", Scope("claims:write")),
    ("workflows::delete_step", Scope("claims:write")),
    ("workflows::deprecate_workflow", Scope("claims:write")),
    ("workflows::evolve_step", Scope("claims:write")),
    ("workflows::ingest_workflow", Scope("claims:write")),
    (
        "workflows::record_behavioral_execution",
        Scope("claims:write"),
    ),
    (
        "workflows::report_hierarchical_outcome",
        Scope("claims:write"),
    ),
    ("workflows::report_outcome", Scope("claims:write")),
    ("workflows::store_workflow", Scope("claims:write")),
];

/// The `RequireScope*` extractors of `middleware::bearer`, and their scope.
const EXTRACTORS: &[(&str, &str)] = &[
    ("RequireScopeRead", "claims:read"),
    ("RequireScopeWrite", "claims:write"),
    ("RequireScopeEdgesWrite", "edges:write"),
    ("RequireScopeEvidenceWrite", "evidence:write"),
    ("RequireScopeAdmin", "claims:admin"),
    ("RequireScopeWebhooksWrite", "webhooks:write"),
    ("RequireScopeAgentsRead", "agents:read"),
    ("RequireScopeAgentsWrite", "agents:write"),
    ("RequireScopeAuditRead", "audit:read"),
    ("RequireScopeGroupsWrite", "groups:write"),
    ("RequireScopeGroupsAdmin", "groups:admin"),
];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn read_stripped(rel: &str) -> String {
    let path = src_dir().join(rel);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    strip_comments(&raw)
}

/// The byte index just past the bracket that closes the one opened at `open`
/// (`src[open]` is `(` or `{`), skipping string literals.
fn close_of(src: &str, open: usize) -> usize {
    let b = src.as_bytes();
    let (o, c) = match b[open] {
        b'(' => (b'(', b')'),
        b'{' => (b'{', b'}'),
        other => panic!("close_of called on {:?}", other as char),
    };
    let (mut depth, mut i, mut in_str) = (0usize, open, false);
    while i < b.len() {
        let ch = b[i];
        if in_str {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
        } else if ch == b'"' {
            in_str = true;
        } else if ch == o {
            depth += 1;
        } else if ch == c {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    panic!("unbalanced bracket at byte {open}");
}

/// The body of the `db` `create_router_with_extensions` in `routes/mod.rs`.
fn db_router_body(mod_rs: &str) -> &str {
    let marker = "#[cfg(feature = \"db\")]\npub fn create_router_with_extensions(";
    let at = mod_rs
        .find(marker)
        .expect("routes/mod.rs has a db `create_router_with_extensions`");
    let open = at + mod_rs[at..].find('{').expect("function body");
    &mod_rs[open..close_of(mod_rs, open)]
}

/// `(METHOD, path, handler)` for every non-GET method router in `body`.
fn write_routes(body: &str) -> Vec<(String, String, String)> {
    routes_of(body, &["post", "put", "patch", "delete"])
}

/// `(METHOD, path, handler)` for every method router of `methods` in `body`.
fn routes_of(body: &str, methods: &[&str]) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = body[from..].find(".route(") {
        let open = from + rel + ".route".len();
        let end = close_of(body, open);
        let args = &body[open + 1..end - 1];
        let q1 = args.find('"').expect("route path literal");
        let q2 = q1 + 1 + args[q1 + 1..].find('"').expect("route path literal end");
        let path = args[q1 + 1..q2].to_string();
        let rest = &args[q2 + 1..];
        for method in methods {
            let needle = format!("{method}(");
            let mut k = 0;
            while let Some(r) = rest[k..].find(&needle) {
                let at = k + r;
                let prev = rest[..at].chars().last();
                k = at + needle.len();
                if prev.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let inner_end = at + method.len() + close_of(&rest[at + method.len()..], 0) - 1;
                let handler = rest[at + needle.len()..inner_end].trim().to_string();
                out.push((method.to_uppercase(), path.clone(), handler));
            }
        }
        from = end;
    }
    out
}

/// `(signature, body)` of the `db` definition of `name` in `src`: the
/// definition not attributed `#[cfg(not(feature = "db"))]`.
fn db_fn<'a>(src: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let mut from = 0;
    while let Some(rel) = src[from..].find(&format!("async fn {name}(")) {
        let at = from + rel;
        from = at + 1;
        let decl_start = at + src[at..].find('(').expect("paren");
        let line_start = src[..at].rfind('\n').map_or(0, |i| i + 1);
        // The attribute lines directly above the declaration.
        let mut attrs = String::new();
        let mut cursor = line_start;
        while cursor > 0 {
            let prev_start = src[..cursor - 1].rfind('\n').map_or(0, |i| i + 1);
            let line = src[prev_start..cursor - 1].trim();
            if line.starts_with("#[") {
                attrs.push_str(line);
                cursor = prev_start;
            } else {
                break;
            }
        }
        if attrs.contains("not(feature = \"db\")") {
            continue;
        }
        let sig_end = close_of(src, decl_start);
        let open = sig_end + src[sig_end..].find('{').expect("fn body");
        return Some((&src[decl_start..sig_end], &src[open..close_of(src, open)]));
    }
    None
}

/// The scopes a handler's own source shows it checking: a `RequireScope*`
/// extractor in its signature, or a scope literal inside the argument list of
/// a `check_scopes(` / `has_scope(` call in its body. An extractor that cannot
/// refuse ([`is_optional`]) shows nothing.
fn scope_evidence(signature: &str, body: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (extractor, scope) in EXTRACTORS {
        let hit = extractor_mentions(signature)
            .into_iter()
            .any(|(at, end)| &signature[at..end] == *extractor && !is_optional(signature, at));
        if hit {
            found.insert((*scope).to_string());
        }
    }
    // Only a literal INSIDE a check call's argument list counts: a handler
    // that checks `claims:read` and names "claims:write" in an error message
    // shows `claims:read`, not both. A call whose scope argument is a local
    // (`check_scopes(&auth, required)`) counts the literals of that local's
    // `let` statement.
    for call in ["check_scopes(", "has_scope("] {
        for (at, _) in body.match_indices(call) {
            let open = at + call.len() - 1;
            // `close_of` returns the index just past the `)`.
            let args = &body[open + 1..close_of(body, open) - 1];
            let before = found.len();
            scope_literals(args, &mut found);
            if found.len() > before {
                continue;
            }
            // The scope argument is the last one; strip `&` and whitespace.
            let last = args.rsplit(',').next().unwrap_or(args);
            let ident = last.trim().trim_start_matches('&').trim();
            if ident.is_empty() || !ident.chars().all(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            if let Some(l) = body.find(&format!("let {ident}")) {
                let end = l + body[l..].find(';').unwrap_or(body.len() - l);
                scope_literals(&body[l..end], &mut found);
            }
        }
    }
    found
}

/// Every scope-shaped string literal (`area:verb`) in `text`.
fn scope_literals(text: &str, found: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(q1) = rest.find('"') {
        let Some(len) = rest[q1 + 1..].find('"') else {
            break;
        };
        let lit = &rest[q1 + 1..q1 + 1 + len];
        if lit.contains(':') && !lit.contains(' ') && !lit.contains('/') {
            found.insert(lit.to_string());
        }
        rest = &rest[q1 + 2 + len..];
    }
}

fn handler_source(handler: &str) -> (String, String) {
    let (module, name) = handler
        .split_once("::")
        .unwrap_or_else(|| panic!("{handler}: not module::fn"));
    (
        read_stripped(&format!("routes/{module}.rs")),
        name.to_string(),
    )
}

#[test]
fn every_non_get_route_is_registered_exactly() {
    let mod_rs = read_stripped("routes/mod.rs");
    let routes = write_routes(db_router_body(&mod_rs));
    assert!(
        routes.len() > 100,
        "CALIBRATION: the parser found {} write routes; the db router has well over 100",
        routes.len()
    );
    let routed: BTreeSet<&str> = routes.iter().map(|(_, _, h)| h.as_str()).collect();
    let table: BTreeSet<&str> = ROUTE_GATES.iter().map(|(h, _)| *h).collect();
    assert_eq!(
        table.len(),
        ROUTE_GATES.len(),
        "a handler is listed twice in ROUTE_GATES"
    );
    let missing: Vec<String> = routes
        .iter()
        .filter(|(_, _, h)| !table.contains(h.as_str()))
        .map(|(m, p, h)| format!("{m} {p} -> {h}"))
        .collect();
    assert!(
        missing.is_empty(),
        "write routes with no entry in ROUTE_GATES. Give each a Gate: the scope its handler \
         checks (preferably a RequireScope* extractor, which refuses before the body is parsed), \
         or an Exempt reason a reviewer will read:\n{}",
        missing.join("\n")
    );
    let stale: Vec<&&str> = table.iter().filter(|h| !routed.contains(**h)).collect();
    assert!(
        stale.is_empty(),
        "ROUTE_GATES entries no db write route uses (delete them): {stale:?}"
    );
}

#[test]
fn every_scoped_route_checks_its_scope() {
    let mut failures = Vec::new();
    for (handler, gate) in ROUTE_GATES {
        let (scope, helper) = match gate {
            Scope(s) => (*s, None),
            Via(s, h) => (*s, Some(*h)),
            Exempt(_) => continue,
        };
        let (src, name) = handler_source(handler);
        let Some((sig, body)) = db_fn(&src, &name) else {
            failures.push(format!("{handler}: no db definition found"));
            continue;
        };
        let evidence = match helper {
            None => scope_evidence(sig, body),
            Some(h) => {
                if !body.contains(&format!("{h}(")) {
                    failures.push(format!("{handler}: does not call its gate helper `{h}`"));
                    continue;
                }
                let Some((hsig, hbody)) = db_fn(&src, h).or_else(|| plain_fn(&src, h)) else {
                    failures.push(format!("{handler}: helper `{h}` not found in its file"));
                    continue;
                };
                scope_evidence(hsig, hbody)
            }
        };
        if !evidence.contains(scope) {
            failures.push(format!(
                "{handler}: ROUTE_GATES says {scope}, the handler's source shows {evidence:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A non-async helper (`fn require_write(...)`), for [`Gate::Via`].
fn plain_fn<'a>(src: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let at = src
        .find(&format!("fn {name}("))
        .or_else(|| src.find(&format!("fn {name}<")))?;
    let decl_start = at + src[at..].find('(')?;
    let sig_end = close_of(src, decl_start);
    let open = sig_end + src[sig_end..].find('{')?;
    Some((&src[decl_start..sig_end], &src[open..close_of(src, open)]))
}

// `also` is read by the MCP half of the table.
#[allow(dead_code)]
#[path = "../../epigraph-mcp/tests/support/scope_twins.rs"]
mod scope_twins;

/// One scope demand a handler makes before it does anything: the caller holds
/// one of `scopes`. `per_request` when the request decides which one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Need {
    scopes: BTreeSet<String>,
    per_request: bool,
}

/// How a scope check is spelled. A function whose source holds one of these is
/// a scope check itself, whatever its name.
const CHECK_TOKENS: &[&str] = &["check_scopes(", "has_scope(", "RequireScope", ".scopes"];

/// The functions that may read `claims:admin` without asking for it: for one
/// verdict, or for acting on another agent's record. It is not a way in.
/// `live_admin_grant` is `api_admin_arm`'s question alone, with no refusal of
/// its own: it answers whether the arm is open, and the ingest hands that to the
/// plan definers, which check the grant again and refuse without it.
const ADMIN_READERS: &[&str] = &[
    "api_admin_arm",
    "live_admin_grant",
    "retract_bba",
    "unretract_bba",
    "update_agent",
];

/// The column-0 functions of `src` that hold a [`CHECK_TOKENS`] token, or call
/// one of the same file that does.
fn checking_fns(src: &str) -> BTreeSet<String> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = found.len();
        let mut current = "";
        for line in src.lines() {
            if !line.starts_with(char::is_whitespace) {
                if let Some(at) = line.find("fn ") {
                    let name = &line[at + 3..];
                    current = &name[..name.find(|c| !is_ident(c)).unwrap_or(name.len())];
                } else if line.starts_with(|c: char| c == '}' || c.is_alphabetic())
                    && !line.starts_with("where")
                {
                    current = "";
                }
            }
            if CHECK_TOKENS.iter().any(|t| line.contains(t))
                || calls(line)
                    .iter()
                    .any(|(_, _, name)| *name != current && found.contains(*name))
            {
                found.insert(current.to_string());
            }
        }
        if found.len() == before {
            return found;
        }
    }
}

/// `(start, open paren, name)` of every free-function call in `body`; a method
/// call and a definition are not one.
fn calls(body: &str) -> Vec<(usize, usize, &str)> {
    body.match_indices('(')
        .filter_map(|(open, _)| {
            let start = body[..open]
                .char_indices()
                .rev()
                .take_while(|(_, c)| is_ident(*c))
                .last()?
                .0;
            let before = &body[..start];
            (!before.ends_with('.') && !before.ends_with("fn ")).then_some((
                start,
                open,
                &body[start..open],
            ))
        })
        .collect()
}

/// How many brackets are open at `at`; 1 is the top level of a `{..}` body.
fn depth_at(body: &str, at: usize) -> usize {
    let b = body.as_bytes();
    let (mut depth, mut i, mut in_str) = (0usize, 0, false);
    while i < at {
        match b[i] {
            b'\\' if in_str => i += 1,
            b'"' => in_str = !in_str,
            _ if in_str => {}
            // A bracket as a char literal, `'('`.
            b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    depth
}

/// Whether the call closed at `end` ends the function on a refusal: it is
/// followed by `?`, or it is the function's own answer.
fn refuses(body: &str, end: usize) -> bool {
    let mut at = end;
    loop {
        at += body[at..].len() - body[at..].trim_start().len();
        if body[at..].starts_with(".await") {
            at += ".await".len();
        } else if let Some(adapter) = [".map_err(", ".map("]
            .into_iter()
            .find(|a| body[at..].starts_with(a))
        {
            at = close_of(body, at + adapter.len() - 1);
        } else {
            return body[at..].starts_with('?') || &body[at..] == "}";
        }
    }
}

/// The scopes `text` names: its literals, and the constants of `src` or of
/// `epigraph_core::canonical_scopes`. An unknown constant is an error.
fn named_scopes(src: &str, text: &str) -> Result<BTreeSet<String>, String> {
    let canonical = strip_comments(
        &std::fs::read_to_string(src_dir().join("../../epigraph-core/src/canonical_scopes.rs"))
            .expect("canonical_scopes.rs"),
    );
    let mut found = BTreeSet::new();
    scope_literals(text, &mut found);
    for word in text
        .split('"')
        .step_by(2)
        .flat_map(|t| t.split(|c| !is_ident(c)))
    {
        if word.len() < 2 || !word.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
            continue;
        }
        let value = [src, canonical.as_str()].into_iter().find_map(|s| {
            let at = s.find(&format!("const {word}: "))?;
            Some(&s[at..at + s[at..].find(';')?])
        });
        let before = found.len();
        scope_literals(value.unwrap_or_default(), &mut found);
        if found.len() == before {
            return Err(format!(
                "a scope check names `{word}`, whose value is not found"
            ));
        }
    }
    Ok(found)
}

/// The scopes `name`, defined in `src`, asks for before it does anything.
///
/// Each check must be one this reads, so an unread one is an error rather than
/// nothing: a `RequireScope*` extractor; `check_scopes(..)?` at the top level
/// of the body, where every scope of the list is asked for; the refusal
/// `if !a.has_scope(..) && !a.has_scope(..) { return Err(..) }`, where any one
/// is enough; or a call of a same-file function that holds one of them. A
/// check whose result is dropped, one inside a condition, and one in a
/// function of another file (`elsewhere`) are errors.
fn needs_of(src: &str, name: &str, elsewhere: &BTreeSet<String>) -> Result<Vec<Need>, String> {
    let (sig, body) = db_fn(src, name)
        .or_else(|| plain_fn(src, name))
        .ok_or(format!("`{name}`: no db definition"))?;
    let mut needs = Vec::new();
    let mut need = |scopes: BTreeSet<String>, per_request| {
        let need = Need {
            scopes,
            per_request,
        };
        if !needs.contains(&need) {
            needs.push(need);
        }
    };
    if sig.contains("RequireScope") {
        let scopes = scope_evidence(sig, "");
        if scopes.is_empty() {
            return Err(format!("`{name}` has an unread RequireScope extractor"));
        }
        for scope in scopes {
            need(BTreeSet::from([scope]), false);
        }
    }
    // `&auth.scopes` is the token's list handed to the provenance record.
    if body.replace("&auth.scopes,", "").contains(".scopes") || body.contains("RequireScope") {
        return Err(format!("`{name}` reads the token's scopes itself"));
    }

    // `if !a.has_scope(..) && .. { return Err(..) }`, and where each one ends.
    let mut any_of = Vec::new();
    for (at, _) in body.match_indices("if ") {
        let Some(len) = body[at..].find('{') else {
            continue;
        };
        let condition = &body[at + 3..at + len];
        let refusal = body[at + len + 1..].trim_start().starts_with("return Err(");
        let negated = condition.split("&&").map(str::trim).all(|part| {
            part.starts_with('!')
                && part.ends_with(')')
                && part.matches("has_scope(").count() == 1
                && !part.contains("||")
        });
        if refusal && negated && depth_at(body, at) == 1 {
            any_of.push((at, at + len, named_scopes(src, condition)?));
        }
    }
    for (at, token) in body.match_indices("has_scope(") {
        let open = at + token.len() - 1;
        let scopes = named_scopes(src, &body[open..close_of(body, open)])?;
        if ADMIN_READERS.contains(&name) && scopes == BTreeSet::from(["claims:admin".to_string()]) {
            continue;
        }
        let (.., asked) = any_of
            .iter()
            .find(|(from, to, _)| (*from..*to).contains(&at))
            .ok_or(format!("`{name}` reads {scopes:?} outside a refusal"))?;
        need(asked.clone(), false);
    }

    let own = checking_fns(src);
    // The cfg block `let r = { .. };` of a handler built two ways is its top
    // level: `submit_challenge` checks first thing inside one.
    let built = body
        .match_indices("#[cfg(feature = \"db\")]")
        .filter_map(|(at, attr)| {
            let after = at + attr.len();
            let open = after + body[after..].find('{')?;
            let head = body[after..open].trim();
            let block = head.is_empty() || (head.starts_with("let ") && head.ends_with('='));
            (block && depth_at(body, at) == 1).then(|| open..close_of(body, open))
        })
        .collect::<Vec<_>>();
    let top_level = |at: usize| {
        let depth = depth_at(body, at);
        depth == 1 || (depth == 2 && built.iter().any(|b| b.contains(&at)))
    };
    for (at, open, called) in calls(body) {
        let end = close_of(body, open);
        let asked: Vec<Need> = if called == "check_scopes" {
            let args = &body[open + 1..end - 1];
            let list = args.split_once(',').map_or(args, |(_, list)| list).trim();
            let local = list.trim_start_matches('&').trim();
            let let_at = body[..at].find(&format!("let {local}"));
            if let (true, Some(l)) = (local.chars().all(is_ident), let_at) {
                vec![Need {
                    scopes: named_scopes(src, &body[l..l + body[l..].find(';').unwrap_or(0)])?,
                    per_request: true,
                }]
            } else {
                named_scopes(src, list)?
                    .into_iter()
                    .map(|scope| Need {
                        scopes: BTreeSet::from([scope]),
                        per_request: false,
                    })
                    .collect()
            }
        } else if own.contains(called) && !body[..at].ends_with("::") && called != name {
            needs_of(src, called, elsewhere)?
        } else if elsewhere.contains(called) && !own.contains(called) {
            return Err(format!(
                "`{name}` calls `{called}`, a scope check of another file"
            ));
        } else {
            continue;
        };
        if called == "check_scopes" && asked.iter().all(|n| n.scopes.is_empty()) {
            return Err(format!("`{name}` checks scopes this lint cannot read"));
        }
        if !asked.is_empty() && !top_level(at) {
            return Err(format!(
                "`{name}` asks for a scope (`{called}`) in a condition only"
            ));
        }
        if !asked.is_empty() && !refuses(body, end) {
            return Err(format!("`{name}` drops the answer of `{called}`"));
        }
        for n in asked {
            need(n.scopes, n.per_request);
        }
    }
    Ok(needs)
}

/// Functions that write the token's scopes into the provenance log and decide
/// nothing by them.
const SCOPE_RECORDERS: &[&str] = &["record_provenance"];

/// The checking functions of every source file but `routes/{module}.rs`.
fn checked_elsewhere(module: &str) -> BTreeSet<String> {
    let own = format!("routes/{module}.rs");
    all_sources()
        .iter()
        .filter(|(file, _)| !file.ends_with(&own))
        .flat_map(|(_, src)| checking_fns(src))
        .filter(|name| !SCOPE_RECORDERS.contains(&name.as_str()))
        .collect()
}

/// What is wrong with one parity row, given the routes of the db router. With
/// `edit`, the handler's file is read with the first text replaced by the
/// second.
fn twin_mismatch(
    route: &str,
    http: scope_twins::Http,
    routes: &[(String, String, String)],
    edit: Option<(&str, &str)>,
) -> Option<String> {
    let Some((_, _, handler)) = routes
        .iter()
        .find(|(method, path, _)| format!("{method} {path}") == route)
    else {
        return Some(format!("{route}: not a route of the db router"));
    };
    let (mut src, name) = handler_source(handler);
    if let Some((from, to)) = edit {
        let (_, body) = db_fn(&src, &name).expect("the handler");
        assert!(
            body.contains(from),
            "CALIBRATION: {handler} has no {from:?}"
        );
        let edited = body.replacen(from, to, 1);
        src = src.replacen(body, &edited, 1);
    }
    let module = handler.split_once("::").expect("module::fn").0;
    let found = match needs_of(&src, &name, &checked_elsewhere(module)) {
        Ok(found) => found,
        Err(e) => return Some(format!("{route} -> {handler}: {e}")),
    };
    let row = |scopes: Vec<&str>, per_request| {
        vec![Need {
            scopes: scopes.into_iter().map(str::to_string).collect(),
            per_request,
        }]
    };
    let expected = match http {
        scope_twins::Http::AnyOf(scopes) => row(scopes.to_vec(), false),
        scope_twins::Http::ForAct(this, others) => row(
            std::iter::once(this)
                .chain(others.iter().copied())
                .collect(),
            true,
        ),
        scope_twins::Http::AndForSome(all, some) => {
            [row(vec![all], false), row(vec![some], true)].concat()
        }
        scope_twins::Http::SignedIn => Vec::new(),
    };
    (found != expected).then(|| {
        format!("{route} -> {handler}: the parity table says {expected:?}, the source {found:?}")
    })
}

/// The MCP side of the same table is `epigraph-mcp/tests/scope_parity.rs`.
#[test]
fn every_mcp_twin_row_matches_its_route() {
    use scope_twins::{Http, Tool, MCP_ONLY, TWINS};
    let mod_rs = read_stripped("routes/mod.rs");
    let routes = routes_of(
        db_router_body(&mod_rs),
        &["get", "post", "put", "patch", "delete"],
    );
    let wrong: Vec<String> = TWINS
        .iter()
        .filter_map(|t| {
            Some(format!(
                "{}: {}",
                t.tool,
                twin_mismatch(t.route, t.http, &routes, None)?
            ))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // CALIBRATION: each kind of row is in the table, and a wrong scope, a
    // scope too many, a missing scope and an unknown route are all reported.
    assert!(TWINS.len() > 80 && !MCP_ONLY.is_empty());
    assert!(TWINS
        .iter()
        .any(|t| matches!(t.rule, Tool::Set(scope, why) if scope != why)));
    for (route, http) in [
        ("POST /api/v1/edges", Http::AnyOf(&["claims:write"])),
        ("POST /api/v1/edges", Http::AnyOf(&["edges:write"])),
        ("POST /api/v1/edges", Http::SignedIn),
        ("PATCH /api/v1/edges/:id", Http::AnyOf(&["edges:write"])),
        ("POST /api/v1/evidence", Http::AnyOf(&["evidence:write"])),
        ("GET /api/v1/recall-events", Http::SignedIn),
        ("GET /api/v1/claims/:id/verify", Http::SignedIn),
        ("GET /api/v1/claims/:id", Http::AnyOf(&["claims:read"])),
        (
            "POST /api/v1/match_candidates/:id/decide",
            Http::AnyOf(&["claims:admin"]),
        ),
        (
            "POST /api/v1/match_candidates/:id/decide",
            Http::AnyOf(&["claims:write"]),
        ),
        ("POST /api/v1/no-such-route", Http::SignedIn),
    ] {
        assert!(
            twin_mismatch(route, http, &routes, None).is_some(),
            "{route} as {http:?} must be reported"
        );
    }
}

/// Edits of a handler's own scope check, each reported against the row the
/// unedited handler matches.
#[test]
fn an_edited_scope_check_no_longer_matches_its_row() {
    use scope_twins::TWINS;
    const EDGE: &str = "crate::middleware::scopes::check_scopes(auth, &[\"edges:write\"])?;";
    const EVIDENCE: &str =
        "!auth.has_scope(\"evidence:write\") && !auth.has_scope(\"evidence:submit\")";
    // The first statement of `list_frames`, which asks for no scope.
    const FRAMES: &str = "{";
    let routes = routes_of(
        db_router_body(&read_stripped("routes/mod.rs")),
        &["get", "post", "put", "patch", "delete"],
    );
    for (tool, from, to, says) in [
        // A wrong scope.
        (
            "link_hierarchical",
            "edges:write",
            "claims:write",
            "the source",
        ),
        // The scope a workflow target takes besides, dropped.
        (
            "link_epistemic",
            "&[\"edges:write\", \"claims:write\"]",
            "&[\"edges:write\"]",
            "the source",
        ),
        // Either evidence scope becomes both.
        (
            "update_with_evidence",
            EVIDENCE,
            "!auth.has_scope(\"evidence:write\") || !auth.has_scope(\"evidence:submit\")",
            "outside a refusal",
        ),
        // A second scope, in the same call and in one of its own.
        (
            "link_hierarchical",
            "&[\"edges:write\"]",
            "&[\"edges:write\", \"claims:admin\"]",
            "the source",
        ),
        (
            "link_hierarchical",
            EDGE,
            "check_scopes(auth, &[\"edges:write\"])?; check_scopes(auth, &[\"claims:admin\"])?;",
            "the source",
        ),
        // Skipped for some callers.
        (
            "link_hierarchical",
            EDGE,
            "if !auth.has_scope(\"claims:admin\") { check_scopes(auth, &[\"edges:write\"])?; }",
            "outside a refusal",
        ),
        (
            "link_hierarchical",
            EDGE,
            "if request.properties.is_some() { check_scopes(auth, &[\"edges:write\"])?; }",
            "in a condition only",
        ),
        // Answer thrown away, three ways.
        (
            "link_hierarchical",
            EDGE,
            "let _ = check_scopes(auth, &[\"edges:write\"]);",
            "drops the answer",
        ),
        (
            "link_hierarchical",
            EDGE,
            "check_scopes(auth, &[\"edges:write\"]).ok();",
            "drops the answer",
        ),
        (
            "verify_claim",
            "require_claims_read(auth_ctx, \"verify_claim\")?;",
            "let _ = require_claims_read(auth_ctx, \"verify_claim\");",
            "drops the answer",
        ),
        // A check on a route that asks for none: plain, through a constant,
        // through a constant nothing defines, and through a helper.
        (
            "list_frames",
            FRAMES,
            "{ check_scopes(&auth, &[\"claims:read\"])?;",
            "the source",
        ),
        (
            "list_frames",
            FRAMES,
            "{ check_scopes(&auth, &[CLAIMS_ADMIN])?;",
            "the source",
        ),
        (
            "list_frames",
            FRAMES,
            "{ check_scopes(&auth, &[FRAME_READ_SCOPE])?;",
            "whose value is not found",
        ),
        (
            "list_frames",
            FRAMES,
            "{ super::mcp_twins::require_claims_read(auth_ctx, \"list_frames\")?;",
            "a scope check of another file",
        ),
    ] {
        let twin = TWINS.iter().find(|t| t.tool == tool).expect(tool);
        let edited = twin_mismatch(twin.route, twin.http, &routes, Some((from, to)));
        assert!(
            edited.as_deref().is_some_and(|e| e.contains(says)),
            "{tool} with {to:?} must be reported as {says:?}: {edited:?}"
        );
    }

    // A helper of the same file is read whatever it is called.
    let helper = "fn gate(auth: &A) -> R {\n    check_scopes(auth, &[\"claims:read\"])\n}\n\n\
                  pub async fn f(\n) -> R {\n    gate(&auth)?;\n    Ok(())\n}\n";
    let read = Need {
        scopes: BTreeSet::from(["claims:read".to_string()]),
        per_request: false,
    };
    assert_eq!(needs_of(helper, "f", &BTreeSet::new()), Ok(vec![read]));
}

#[test]
fn every_exemption_says_why() {
    for (handler, gate) in ROUTE_GATES {
        if let Exempt(reason) = gate {
            assert!(
                reason.split_whitespace().count() >= 6,
                "{handler}: an exemption needs a reason a reviewer can check, got {reason:?}"
            );
        }
    }
}

#[test]
fn the_scope_evidence_scanner_is_not_vacuous() {
    // A handler with no gate, as the write handlers were.
    let ungated = "pub async fn create_frame(\n    State(state): State<AppState>,\n    \
                   Json(request): Json<CreateFrameRequest>,\n) -> Result<(), ApiError> {\n    \
                   let row = FrameRepository::create(&state.db_pool, \"claims:write\").await?;\n    \
                   Ok(())\n}\n";
    let (sig, body) = db_fn(ungated, "create_frame").expect("probe parses");
    assert!(
        scope_evidence(sig, body).is_empty(),
        "a scope literal with no check call is not evidence"
    );

    let extractor =
        "pub async fn f(\n    _scope: crate::middleware::bearer::RequireScopeWrite,\n    \
                     State(state): State<AppState>,\n) -> R {\n    Ok(())\n}\n";
    let (sig, body) = db_fn(extractor, "f").unwrap();
    assert_eq!(
        scope_evidence(sig, body),
        BTreeSet::from(["claims:write".to_string()])
    );
    // A longer extractor name is not the shorter one.
    let longer = "pub async fn f(\n    _s: RequireScopeWriteish,\n) -> R {\n    Ok(())\n}\n";
    let (sig, body) = db_fn(longer, "f").unwrap();
    assert!(scope_evidence(sig, body).is_empty());

    let checked = "pub async fn f(\n    auth: AuthContext,\n) -> R {\n    \
                   check_scopes(&auth, &[\"edges:write\"])?;\n    Ok(())\n}\n";
    let (sig, body) = db_fn(checked, "f").unwrap();
    assert_eq!(
        scope_evidence(sig, body),
        BTreeSet::from(["edges:write".to_string()])
    );

    // A scope named outside the check call (here in an error message) is not
    // evidence: the handler checks claims:read, and that is all it shows.
    let mismatched = "pub async fn f(\n    auth: AuthContext,\n) -> R {\n    \
                      if !auth.has_scope(\"claims:read\") {\n        \
                      return Err(forbidden(\"needs claims:write\"));\n    }\n    \
                      let _ = \"claims:write\";\n    Ok(())\n}\n";
    let (sig, body) = db_fn(mismatched, "f").unwrap();
    assert_eq!(
        scope_evidence(sig, body),
        BTreeSet::from(["claims:read".to_string()])
    );

    // A scope chosen into a local and passed to the check is read from the
    // local's `let` statement.
    let via_local = "pub async fn f(\n    auth: AuthContext,\n) -> R {\n    \
                     let required: &[&str] = if x { &[\"claims:admin\"] } else { \
                     &[\"claims:write\"] };\n    \
                     check_scopes(&auth, required)?;\n    Ok(())\n}\n";
    let (sig, body) = db_fn(via_local, "f").unwrap();
    assert_eq!(
        scope_evidence(sig, body),
        BTreeSet::from(["claims:admin".to_string(), "claims:write".to_string()])
    );

    // The db definition is chosen over a `not(db)` stub of the same name.
    let both = "#[cfg(not(feature = \"db\"))]\npub async fn f(\n) -> R {\n    Ok(())\n}\n\n\
                #[cfg(feature = \"db\")]\npub async fn f(\n    _s: RequireScopeAdmin,\n) -> R {\n    \
                Ok(())\n}\n";
    let (sig, body) = db_fn(both, "f").unwrap();
    assert_eq!(
        scope_evidence(sig, body),
        BTreeSet::from(["claims:admin".to_string()])
    );

    // The route parser sees chained and multi-line method routers.
    let router = "{\n    Router::new()\n        .route(\"/a\", get(m::read).post(m::write))\n        \
                  .route(\n            \"/b/:id\",\n            put(n::replace),\n        )\n        \
                  .route(\"/c\", get(m::only_read))\n}";
    let routes = write_routes(router);
    assert_eq!(
        routes,
        vec![
            ("POST".to_string(), "/a".to_string(), "m::write".to_string()),
            (
                "PUT".to_string(),
                "/b/:id".to_string(),
                "n::replace".to_string()
            ),
        ]
    );
}

/// `src`, comments stripped, without its test modules: each column-0
/// `#[cfg(test)]` or `#[cfg(all(test, ..))]` `mod`, up to the first column-0
/// `}`. Ending early (a raw string with a `}` line) leaves more to scan, not
/// less.
fn without_test_modules(src: &str) -> String {
    let mut out = String::new();
    let mut lines = strip_comments(src)
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>()
        .into_iter()
        .peekable();
    while let Some(line) = lines.next() {
        if !(line.starts_with("#[cfg(test)]") || line.starts_with("#[cfg(all(test,")) {
            out.push_str(&line);
            out.push('\n');
            continue;
        }
        while lines
            .peek()
            .is_some_and(|l| l.trim().is_empty() || l.starts_with("#["))
        {
            lines.next();
        }
        let opens_module = lines.peek().is_some_and(|l| {
            let decl = l
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            decl.starts_with("mod ") && l.ends_with('{')
        });
        if opens_module {
            for l in lines.by_ref() {
                if l == "}" {
                    break;
                }
            }
        }
    }
    out
}

/// Every `src/**/*.rs` file, as `(path, source without test modules)`.
fn all_sources() -> Vec<(String, String)> {
    let mut dirs = vec![src_dir()];
    let mut out = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("src is readable") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let raw = std::fs::read_to_string(&path).expect("source is UTF-8");
                out.push((path.display().to_string(), without_test_modules(&raw)));
            }
        }
    }
    out.sort();
    out
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The byte ranges of every identifier in `src` that starts `RequireScope`.
fn extractor_mentions(src: &str) -> Vec<(usize, usize)> {
    src.match_indices("RequireScope")
        .filter(|(at, _)| !src[..*at].ends_with(is_ident))
        .map(|(at, _)| {
            let len = src[at..].find(|c| !is_ident(c)).unwrap_or(src.len() - at);
            (at, at + len)
        })
        .collect()
}

/// `text` without a trailing path prefix (`crate::middleware::bearer::`) or
/// trailing whitespace.
fn before_path(text: &str) -> &str {
    let mut t = text.trim_end();
    while let Some(head) = t.strip_suffix("::") {
        t = head.trim_end().trim_end_matches(is_ident).trim_end();
    }
    t
}

/// The brackets still open at `at`, innermost first, as their byte offsets.
/// Stops after the first `{`, or at a `;` outside every closed bracket.
fn open_brackets(src: &str, at: usize) -> Vec<usize> {
    let b = src.as_bytes();
    let (mut closed, mut open) = (Vec::new(), Vec::new());
    for i in (0..at).rev() {
        match b[i] {
            // The `>` of `->` and `=>` closes nothing.
            b'>' if i > 0 && matches!(b[i - 1], b'-' | b'=') => {}
            c @ (b')' | b']' | b'}' | b'>') => closed.push(c),
            b'<' => {
                if closed.last() == Some(&b'>') {
                    closed.pop();
                } else if closed.is_empty() {
                    open.push(i);
                }
            }
            c @ (b'(' | b'[' | b'{') => {
                while closed.last() == Some(&b'>') {
                    closed.pop();
                }
                if closed.pop().is_none() {
                    open.push(i);
                    if c == b'{' {
                        break;
                    }
                }
            }
            b';' if closed.is_empty() => break,
            _ => {}
        }
    }
    open
}

/// Whether the extractor named at `src[at..end]` is used as the framework
/// means it to be: extracted in a parameter, named as a type, imported under
/// its own name, or built with `check`. Everything else (the tuple
/// constructor called or passed as a function, a struct literal, an alias) can
/// make one without a scope check, so the list is of what is allowed.
fn is_checked_use(src: &str, at: usize, end: usize) -> bool {
    let before = before_path(&src[..at]);
    let after = src[end..].trim_start();
    if before.ends_with("require_scope_extractor!(") {
        return true;
    }
    if let Some(item) = after.strip_prefix("::") {
        return item.trim_start().starts_with("check(");
    }
    if after.starts_with('(') {
        // `RequireScopeWrite(auth): RequireScopeWrite` in a parameter list.
        let rest = after[close_of(after, 0)..].trim_start();
        return rest.starts_with(':') && !rest.starts_with("::");
    }
    let statement = &src[src[..at].rfind(';').map_or(0, |i| i + 1)..at];
    let in_use_item = statement
        .match_indices("use ")
        .any(|(i, _)| !statement[..i].ends_with(is_ident));
    if in_use_item {
        return after.starts_with([',', '}', ';']);
    }
    if before.ends_with("->") {
        return true;
    }
    if before.ends_with('<') {
        return after.starts_with([',', '>']);
    }
    if before.ends_with(':') {
        // `field: RequireScopeWrite,` in braces may be a value, so it needs
        // the parameter list's `(` around it.
        let in_parens = open_brackets(src, at)
            .first()
            .is_some_and(|i| src.as_bytes()[*i] == b'(');
        return after.starts_with(['=', '|', '>']) || (in_parens && after.starts_with([',', ')']));
    }
    false
}

/// Whether the type named at `at` is inside an `Option<..>` or `Result<..>`,
/// at any depth and under any path.
fn is_optional(src: &str, at: usize) -> bool {
    open_brackets(src, at).into_iter().any(|open| {
        // `Option<..>`, and the turbofish spelling `Option::<..>`.
        let head = src[..open].trim_end();
        let head = head.strip_suffix("::").unwrap_or(head).trim_end();
        let name = &head[head.trim_end_matches(is_ident).len()..];
        src.as_bytes()[open] == b'<' && matches!(name, "Option" | "Result")
    })
}

/// The lines of `src` that put an extractor inside an `Option` or `Result`.
fn optional_extractors(src: &str) -> Vec<String> {
    extractor_mentions(src)
        .into_iter()
        .filter(|(at, _)| is_optional(src, *at))
        .map(|(at, _)| line_of(src, at))
        .collect()
}

/// The lines of `src` that use an extractor any other way.
fn unchecked_uses(src: &str) -> Vec<String> {
    extractor_mentions(src)
        .into_iter()
        .filter(|(at, end)| !is_checked_use(src, *at, *end))
        .map(|(at, _)| line_of(src, at))
        .collect()
}

fn line_of(src: &str, at: usize) -> String {
    let start = src[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = src[at..].find('\n').map_or(src.len(), |i| at + i);
    src[start..end].trim().to_string()
}

#[test]
fn no_source_builds_a_scope_extractor_unchecked() {
    let sources = all_sources();
    let mentions: usize = sources
        .iter()
        .map(|(_, src)| extractor_mentions(src).len())
        .sum();
    assert!(
        mentions > 75,
        "CALIBRATION: only {mentions} extractor mentions found in src/"
    );
    let failures: Vec<String> = sources
        .iter()
        .flat_map(|(path, src)| {
            unchecked_uses(src)
                .into_iter()
                .map(move |l| format!("{path}: {l}"))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "a RequireScope* extractor stands for a scope check that has run. Take it as a handler \
         parameter, or build it with its `check`:\n{}",
        failures.join("\n")
    );
}

#[test]
fn the_unchecked_use_scanner_is_not_vacuous() {
    for refused in [
        "fn f() { h(RequireScopeWrite(auth)) }",
        "fn f() { h(crate::middleware::bearer::RequireScopeWrite(auth)) }",
        "fn f() { h(RequireScopeWrite (auth), b) }",
        "fn f() { let s = RequireScopeWrite(auth); }",
        "fn f() { auth.map(RequireScopeWrite) }",
        "fn f() { let make = RequireScopeWrite; }",
        "fn f() { h(RequireScopeWrite { 0: auth }) }",
        "fn f() { let s = S { gate: RequireScopeWrite { 0: auth } }; }",
        "fn f() { let s = S { make: RequireScopeWrite, n: 1 }; }",
        "fn f() { h(S { gate: RequireScopeWrite }) }",
        "use bearer::{AuthContext, RequireScopeWrite as W};",
        "type W = RequireScopeWrite;",
        "impl RequireScopeWrite { fn any(a: AuthContext) -> Self { Self(a) } }",
        "impl From<AuthContext> for RequireScopeWrite {}",
    ] {
        assert_eq!(unchecked_uses(refused).len(), 1, "not refused: {refused}");
    }
    for allowed in [
        "async fn f(\n    RequireScopeWrite(auth): RequireScopeWrite,\n    b: B,\n) {}",
        "async fn f(_s: crate::middleware::bearer::RequireScopeWrite) {}",
        "use crate::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};",
        "use crate::middleware::bearer::RequireScopeWrite;",
        "fn f() -> R { let s: RequireScopeWrite = RequireScopeWrite::check(auth)?; }",
        "fn f() -> RequireScopeWrite { g() }",
        "fn f() { from_extractor::<RequireScopeWrite>() }",
        "require_scope_extractor!(RequireScopeWrite, \"claims:write\");",
    ] {
        assert_eq!(unchecked_uses(allowed), Vec::<String>::new());
    }

    // A test module is skipped, and only the module: what follows is scanned.
    let file = "#[cfg(test)]\nmod tests {\n    fn f() { h(RequireScopeAdmin(a)) }\n}\n\
                #[cfg(test)]\nconst N: u8 = 1;\nfn g() { h(RequireScopeWrite(a)) }\n";
    assert_eq!(
        unchecked_uses(&without_test_modules(file)),
        vec!["fn g() { h(RequireScopeWrite(a)) }".to_string()]
    );
}

#[test]
fn no_handler_makes_a_scope_extractor_optional() {
    let failures: Vec<String> = all_sources()
        .iter()
        .flat_map(|(path, src)| {
            optional_extractors(src)
                .into_iter()
                .map(move |l| format!("{path}: {l}"))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "axum runs the handler when an extractor inside Option<..> or Result<..> refuses, so \
         these check no scope. Take the extractor bare:\n{}",
        failures.join("\n")
    );
}

#[test]
fn the_optional_extractor_scanner_is_not_vacuous() {
    for ty in [
        "Option<RequireScopeWrite>",
        "Option<crate::middleware::bearer::RequireScopeWrite>",
        "Option < RequireScopeWrite >",
        "std::option::Option<\n        RequireScopeWrite,\n    >",
        "Result<RequireScopeWrite, ApiError>",
        "Result<(State<AppState>, RequireScopeWrite), ApiError>",
        "Option<Extension<RequireScopeWrite>>",
        "Option::<RequireScopeWrite>",
    ] {
        let src = format!(
            "pub async fn f(\n    State(s): State<AppState>,\n    scope: {ty},\n) -> R {{\n    \
             Ok(())\n}}\n"
        );
        assert_eq!(optional_extractors(&src).len(), 1, "not refused: {ty}");
        let (sig, body) = db_fn(&src, "f").unwrap();
        assert!(
            scope_evidence(sig, body).is_empty(),
            "counted as a check: {ty}"
        );
    }
    // An `Option` that has closed before the extractor does not enclose it.
    let bare = "pub async fn f(\n    q: Option<Query<Q>>,\n    \
                RequireScopeWrite(auth): RequireScopeWrite,\n    b: Option<Json<B>>,\n\
                ) -> Result<(), ApiError> {\n    Ok(())\n}\n";
    assert_eq!(optional_extractors(bare), Vec::<String>::new());
    let (sig, body) = db_fn(bare, "f").unwrap();
    assert_eq!(
        scope_evidence(sig, body),
        BTreeSet::from(["claims:write".to_string()])
    );
}
