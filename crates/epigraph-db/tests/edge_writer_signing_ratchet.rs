//! Ratchet: every edge-emitting code path is registered with its signing
//! status, and the register can only shrink (backlog `dae795f8`, step 3).
//!
//! # Why
//!
//! Edges carry the EVENT semantics of the noun-claim / verb-edge model (who
//! spawned what, which run asserts which fact), and an edge row is only
//! independently verifiable if its writer attested it
//! (`EdgeSignatureRepository::sign_created_edge_conn`, migration-free since the
//! columns exist). Coverage was "realised per writer", so nothing stopped a new
//! writer from landing unsigned and nobody had an inventory of the old ones.
//! This file IS that inventory, measured from the tree.
//!
//! # What it measures
//!
//! Every non-test source file under `crates/*/src`, line by line, for an
//! edge-emitting site: a call to one of the `EdgeRepository` insert
//! primitives ([`CALLS`]) or a raw `INSERT INTO edges` / `INSERT INTO
//! public.edges` statement. Sites are keyed by `(file, enclosing fn)` with an
//! exact count. Rust line comments and `#[cfg(..test..)] mod` blocks are
//! skipped, so a doc-comment mention and an in-crate unit test are not
//! writers.
//!
//! And the DATABASE-SIDE writers: every SQL function (SECURITY DEFINER entry
//! point or trigger function) defined in `migrations/*.sql` whose LIVE
//! definition inserts into `edges` ([`DB_REGISTER`]). Files are read in
//! migration order and `CREATE [OR REPLACE] FUNCTION` / `DROP FUNCTION` in
//! statement order, so only each function's latest definition counts, and a
//! site is keyed by `(the migration holding that definition, function)`: a
//! later migration that redefines a registered function trips the ratchet
//! until its entry is moved to the new file and re-reviewed. One-shot data
//! statements (a top-level `INSERT` or `DO` block) run once at migrate time
//! and are not writers.
//!
//! # The rules
//!
//! * A new site (a new function, or one more site in a registered function) is
//!   a failure until it is registered here. Sign it and register it
//!   [`Signed`], or register it [`Unsigned`] with the reason it cannot sign.
//!   A writer signs AT INSERT (ruling R-50: an `EdgeRepository::*_signed_conn`
//!   twin called with the writer's `EdgeSigningKey`, which also signs a
//!   world-owned structural edge no application session may UPDATE), or
//!   after it (`sign_created_edge_conn` on the writer's connection, for an
//!   edge THIS act created and the session may update).
//! * A [`Signed`] entry's function must call `sign_created_edge_conn`, or a
//!   signed twin and name its key ([`signs`]), so a signed writer cannot
//!   silently stop signing. And PER SITE ([`site_problems`]): in a function
//!   that signs at INSERT, every primitive call must be a signed twin whose
//!   key argument is not a literal `None`, so one site of a multi-site writer
//!   cannot revert unseen.
//! * A site that disappears must have its entry REMOVED (exact match both ways).
//! * [`UNSIGNED_SITES_HIGH_WATER`] is the exact number of unsigned sites
//!   (Rust and database). It should only go down: signing a writer lowers it
//!   in the same commit. The test checks that the number EQUALS the register,
//!   not that it never rises: raising it (a new unsigned writer) is a
//!   reviewed act, visible in the diff of this file, not something the test
//!   can refuse.
//!
//! # What it does not see
//!
//! Whether a [`Signed`] writer's edges are really signed. The check reads the
//! call, and `sign_created_edge_conn` returns `Ok(NotSignable)` without an
//! error for an edge the session may not update (a world-owned structural
//! verb-edge, another writer's edge). Every writer flipped to `Signed` needs a
//! DB test asserting that its edge carries a verifying v1 signature
//! (`EdgeSignatureRepository::verify_conn`).
//!
//! A writer that builds `INSERT INTO edges` from pieces split across string
//! literals or lines, or that calls a private wrapper with another name, is
//! invisible to a line scanner. On the SQL side the scanner reads
//! dollar-quoted function bodies (`AS $$ .. $$`, `AS $tag$ .. $tag$`) with
//! `--` comments removed; it does not see a body quoted with single quotes, an
//! `INSERT` assembled by `EXECUTE format(..)`, or a writer reached only
//! through a function of another name (none of these write edges in-tree
//! today), and it keys overloads by name. The wrappers in-tree today are themselves
//! sites (`emit_verb_edge_best_effort`, `create_edge_under_savepoint`, the
//! `EdgeRepository` primitives), so their callers are covered through them.

mod source_files;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The `EdgeRepository` insert primitives. The symmetric family is matched by
/// prefix so `create_symmetric_if_absent{,_conn,_returning,_oriented,..}` all
/// count.
const CALLS: &[&str] = &[
    "EdgeRepository::create(",
    "EdgeRepository::create_if_not_exists(",
    "EdgeRepository::create_if_not_exists_conn(",
    "EdgeRepository::create_if_absent_including_retracted(",
    "EdgeRepository::create_if_absent_including_retracted_conn(",
    "EdgeRepository::create_symmetric_if_absent",
    "EdgeRepository::create_processed_by_stamp_if_absent_conn(",
    // The INSERT-time signed twins (ruling R-50); the symmetric family's
    // `_signed_conn` forms match the prefix above.
    "EdgeRepository::create_signed(",
    "EdgeRepository::create_signed_conn(",
    "EdgeRepository::create_if_not_exists_signed_conn(",
    "EdgeRepository::create_if_absent_including_retracted_signed_conn(",
    "EdgeRepository::create_processed_by_stamp_if_absent_signed_conn(",
    // The document ingest's `paper -ingested_claim-> claim` record: a signed
    // twin taking the walk's key, so each walk's call is checked per site.
    "ClaimIngestRepository::record_signed_conn(",
    // The document ingest's marked writer's primitive: one row of a fact per
    // ingest principal (`ingest_written.rs`).
    "EdgeRepository::create_if_absent_for_ingest_principal_signed_conn(",
    // The operator's author replacement record: takes the walk's key.
    "epigraph_db::record_author_replacement_signed_conn(",
    // A public plan's `executes` edge through migration 414's definer
    // (`add_step` when the caller does not write the plan's group): a signed
    // twin taking the transport's key.
    "EdgeRepository::create_plan_member_by_definer_signed_conn(",
    "EdgeRepository::create_plan_members_by_definer_signed_conn(",
    // A plan's own chain link (482): the ordinary signed twin, or its definer.
    "EdgeRepository::create_plan_claim_link_signed_conn(",
];

/// SQL entry points that INSERT an edge with an attestation the CALLER binds
/// (ruling R-50 through a definer, [`CallerAttested`]): a Rust line calling
/// one is an edge-emitting site, like a raw `INSERT INTO edges`.
/// Matched as a CALL with bound arguments (`name($1`), so a register or
/// a grant naming the function's signature is not a site.
const DEFINER_EDGE_WRITERS: &[&str] = &[
    "epigraph_add_plan_member($1",
    "epigraph_add_plan_claim_link($1",
];

/// The after-the-fact signing call: one way a [`Signed`] writer attests.
const SIGN_CALL: &str = "sign_created_edge_conn";

/// The INSERT-time way (ruling R-50): a signed twin called with a key the
/// writer holds. A [`Signed`] function must name both a signed twin
/// (`*_signed_conn`, or `create_signed` on a pool) and the key (`edge_signing_key()` / an `EdgeSigningKey`).
const SIGNED_TWINS: &[&str] = &["_signed_conn(", "EdgeRepository::create_signed("];
const KEY_MARKERS: &[&str] = &["edge_signing_key", "EdgeSigningKey"];

/// The attested INSERT itself (`edge_signature::insert_attested_conn`): it
/// signs the edge message in the statement that writes the row.
const SIGN_AT_INSERT: &str = "sign_entity(SignedEntity::Edge";

/// Whether a function body attests the edges it creates, by any of the three
/// ways above.
fn signs(body: &str) -> bool {
    body.contains(SIGN_CALL)
        || body.contains(SIGN_AT_INSERT)
        || (SIGNED_TWINS.iter().any(|t| body.contains(t))
            && KEY_MARKERS.iter().any(|k| body.contains(k)))
}

/// The text of the call starting at `at` in `body`: from the primitive's name
/// through its balanced argument list (the key argument sits on a later line
/// than the name in most writers).
fn call_span(body: &str, at: usize) -> &str {
    let Some(open) = body[at..].find('(').map(|i| at + i) else {
        return &body[at..];
    };
    let mut depth = 0i64;
    for (i, c) in body[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &body[at..=open + i];
                }
            }
            _ => {}
        }
    }
    &body[at..]
}

/// The top-level arguments of a call span (`Name(a, b(c, d), e)` -> `a`,
/// `b(c, d)`, `e`), trimmed.
fn call_args(span: &str) -> Vec<String> {
    let Some(open) = span.find('(') else {
        return Vec::new();
    };
    let inner = &span[open + 1..span.len().saturating_sub(1)];
    let mut out = Vec::new();
    let mut depth = 0i64;
    let mut cur = String::new();
    for c in inner.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// PER-SITE checks of a [`Signed`] function's body (backlog `dae795f8`): the
/// body-level [`signs`] cannot see ONE site of a multi-site writer reverting
/// to the unsigned primitive, or passing a literal `None` key. Every
/// primitive call in a function that signs at INSERT must be a signed twin
/// whose key argument (the second) is not `None`. A function that signs
/// after the INSERT (`sign_created_edge_conn`) or is the attested INSERT
/// itself is exempt: its sites are unsigned calls by design.
fn site_problems(body: &str) -> Vec<String> {
    if body.contains(SIGN_CALL) || body.contains(SIGN_AT_INSERT) {
        return Vec::new();
    }
    let mut starts: Vec<usize> = CALLS
        .iter()
        .flat_map(|c| body.match_indices(c).map(|(i, _)| i))
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let mut problems = Vec::new();
    for (n, at) in starts.into_iter().enumerate() {
        let span = call_span(body, at);
        let name = &span[..span.find('(').unwrap_or(span.len())];
        let twin = name.ends_with("_signed_conn") || name == "EdgeRepository::create_signed";
        if !twin {
            problems.push(format!(
                "site {} calls the UNSIGNED primitive {name}",
                n + 1
            ));
            continue;
        }
        if call_args(span).get(1).map(String::as_str) == Some("None") {
            problems.push(format!("site {} passes a None key to {name}", n + 1));
        }
    }
    problems
}

/// Why an unsigned site does not sign. Each is a measured property of the
/// tree, not a preference.
const NO_KEY_CLI: &str = "an operator CLI on a database DSN with no entity signer";
const NO_KEY_ENGINE: &str = "epigraph-engine (matching) holds no signing key, and its one \
     caller (`run_pipeline`, called only by the cross_source_sweep operator CLI on the \
     maintenance DSN) has none to pass";
const REPO_FOR_CLI: &str = "a repository act whose only caller is an operator CLI on the \
     maintenance DSN; it takes no key because that CLI has no entity signer to pass";
const PRIMITIVE: &str = "the unsigned arm (no key) of an EdgeRepository insert primitive; a \
     writer signs by passing its key to the primitive's _signed_conn twin";

const NO_KEY_DB_FUNCTION: &str = "a database function (SECURITY DEFINER entry point or \
     trigger) holds no entity key; its edges could only be signed at INSERT time by a key the \
     caller passes in, or by a database-held key (backlog dae795f8 Q2)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// The function attests the edges it creates.
    Signed,
    /// The function does not sign, for the stated reason.
    Unsigned(&'static str),
    /// DATABASE functions only: the function INSERTs the attestation its
    /// CALLER computed and passed in (ruling R-50 through a definer:
    /// `content_hash`, `signature`, `signer_id` bound from the parameters
    /// `p_digest`, `p_signature`, `p_signer`), so the edge is signed by the
    /// transport key of the Rust writer that calls it, itself a registered
    /// [`Signed`] site. [`every_caller_attested_db_writer_binds_its_callers_attestation`]
    /// reads the live body for the binding.
    CallerAttested,
}
use Status::{CallerAttested, Signed, Unsigned};

struct Site {
    file: &'static str,
    func: &'static str,
    count: usize,
    status: Status,
}

const fn site(file: &'static str, func: &'static str, count: usize, status: Status) -> Site {
    Site {
        file,
        func,
        count,
        status,
    }
}

/// The exact number of unsigned edge-emitting sites, Rust ([`REGISTER`]) plus
/// database ([`DB_REGISTER`]). Should only go down; see the module docs.
// 47: this branch's 46 plus main's supersede-act AUTHORED edge (R-23), one
// more unsigned REPO_INTERNAL site (#704's merge of main raised its own
// count 103 -> 104 for the same site).
// 48: the document ingest record's insert primitive
// (`ClaimIngestRepository::record_signed_conn`), registered PRIMITIVE like the
// `EdgeRepository` twins: unsigned only when a caller passes no key, and both
// of its callers pass the walk's key.
// 39: the epigraph-ingest-executor shard. Its ten sites (the plan walk's
// three, add_step's six, the AUTHORED record's one) take the entry point's
// key and call the signed twins; the MCP tools pass the server's key and the
// HTTP routes the API's.
// 35: four caller-less repository writers removed rather than signed
// (`AnalysisRepository::{link_evidence, link_claim}`,
// `ClaimRepository::inherit_evidence`, `SemanticLinkRepository::create`): no
// production path called them, so there was no transport key to sign with.
// 34: the match promotion's matcher edge (`promote_if_pending_conn`), signed
// with the deciding transport's key through the any-state symmetric twin.
// Not changed: the matcher pipeline's `write_edge` (NO_KEY_ENGINE).
// 29: the claim acts (supersede 2, evolve_step 1, consolidate 1, the dedup
// mark's identity edge 1) sign with the request transport's key. Not
// changed: the legacy dedup identity backfill (REPO_FOR_CLI).
// 27: the analysis bundle (`persist_bundle`, 2) signs with the API's key.
// 25: the staged-edge promotion: its two bulk copies became one signed
// per-row site.
// 26: the bug-report intake's evidence -> claim edge (migration 211, a
// database function with no key; backlog 2d60f619, merged on staging batch 4).
// The evidence -> claim edge backfill writes through the signed
// `EvidenceRepository::link_to_claims_signed_conn`, so it adds no site.
// 22: the `experiment` command's four sites are gone; it runs the shared loop
// (`epigraph_engine::hypothesis_loop`, backlog 2e64b8a2), whose five sites take
// the caller's key. Not changed: the command's own edges, which it writes with
// no key to pass.
// 21: `method_search` stores nothing, so its one site is gone.
const UNSIGNED_SITES_HIGH_WATER: usize = 21;

/// A database-side edge writer: the migration holding the function's LIVE
/// definition, the function, and its `INSERT INTO edges` count.
struct DbSite {
    migration: &'static str,
    function: &'static str,
    count: usize,
    status: Status,
}

/// The database-side inventory, measured from `migrations/*.sql`.
const DB_REGISTER: &[DbSite] = &[
    // The bug-report intake's evidence -> claim edge (migration 211, backlog
    // 2d60f619): a database function, so no transport key. Its live
    // definition is 527's (272 adds the intake marker, backlog e690866c, and
    // 527 the claim's dedup lock; both leave the edge INSERT as 211 wrote it).
    DbSite {
        migration: "527_bug_report_dedup_lock.sql",
        function: "epigraph_submit_bug_report",
        count: 1,
        status: Unsigned(NO_KEY_DB_FUNCTION),
    },
    // The legacy-author OPERATED_BY backfill (custodian role).
    DbSite {
        migration: "123_custodian_role.sql",
        function: "epigraph_link_legacy_authors",
        count: 1,
        status: Unsigned(NO_KEY_DB_FUNCTION),
    },
    // OPERATED_BY, behind epigraph_link_operator and the identity lineage.
    DbSite {
        migration: "161_agent_identity_lineage.sql",
        function: "epigraph_link_operator_body",
        count: 1,
        status: Unsigned(NO_KEY_DB_FUNCTION),
    },
    DbSite {
        migration: "122_operator_binding.sql",
        function: "epigraph_link_retired_agent",
        count: 1,
        status: Unsigned(NO_KEY_DB_FUNCTION),
    },
    DbSite {
        migration: "122_operator_binding.sql",
        function: "epigraph_link_retired_shared_signer",
        count: 1,
        status: Unsigned(NO_KEY_DB_FUNCTION),
    },
    // The role-assignment audit trigger (OCCUPIES verb-edges). 315 re-states
    // it (the projection is team-only, owned by `epigraph_role_edge_owner`);
    // still one unsigned INSERT, no key in a database function.
    DbSite {
        migration: "315_role_edges_team_only.sql",
        function: "epigraph_role_assignments_audit",
        count: 1,
        status: Unsigned(NO_KEY_DB_FUNCTION),
    },
    // A public plan's `executes` edge for `add_step` when the caller does not
    // write the plan's group (operator ruling 2026-12-06, option 1): the
    // attestation is computed by the caller's transport key and bound as
    // passed (`edge_signature::insert_plan_members_by_definer_conn`, Signed).
    // Migration 435 re-states the body (authority: a writer of the plan's
    // owner group, or the audited claims:admin act); the INSERT is unchanged.
    DbSite {
        migration: "435_workflow_owner_group_definers.sql",
        function: "epigraph_add_plan_member",
        count: 1,
        status: CallerAttested,
    },
    // A workflow edit's link between two of a plan's own claims, attested by
    // its caller (`edge_signature::insert_plan_claim_link_by_definer_conn`).
    // Migrations 505 and 523 re-state 482's body; the INSERT is unchanged.
    DbSite {
        migration: "523_plan_claim_link_source_team.sql",
        function: "epigraph_add_plan_claim_link",
        count: 1,
        status: CallerAttested,
    },
];

/// The inventory (backlog `dae795f8` step 1), measured.
const REGISTER: &[Site] = &[
    // `routes/assess.rs::assess_claim` (3, Signed) is gone (backlog 74feb76b):
    // its WITHIN_FRAME edge goes through `belief.rs::create_edge_under_savepoint`
    // on its stamped transaction, and its two dead `evidence -> claim` writes
    // were deleted.
    site(
        "crates/epigraph-api/src/routes/belief.rs",
        "create_edge_under_savepoint",
        1,
        Signed,
    ),
    // 2 -> 1 (backlog 97ae5b9c): one signed call in the loop over the structural
    // edges, whatever the claim's visibility.
    // A run's `tests_hypothesis` edge (backlog 4e639884).
    site(
        "crates/epigraph-api/src/routes/runs.rs",
        "create_run",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/claims.rs",
        "create_claim_core",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/community.rs",
        "add_member",
        1,
        Signed,
    ),
    // 3 -> 1 (backlog 1c822492): the AUTHORED / TRACES / HAS_TRACE edges are
    // one signed `create_signed_conn` call in a loop over the three, on the
    // caller's stamped transaction. Still three signed edges per request.
    site(
        "crates/epigraph-api/src/routes/conventions.rs",
        "learn_convention",
        1,
        Signed,
    ),
    // 1 -> 2 (backlog d7368e01): the sharer's AUTHORED edge onto its copy
    // joins the SHARED_BY edge, both signed.
    site(
        "crates/epigraph-api/src/routes/conventions.rs",
        "share_skill",
        2,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/edges.rs",
        "create_edge_core",
        3,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/edges.rs",
        "create_hierarchical_edge",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/edges.rs",
        "relate_claims",
        2,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/provenance.rs",
        "set_provenance",
        4,
        Signed,
    ),
    site(
        "crates/epigraph-api/src/routes/submit.rs",
        "persist_packet",
        4,
        Signed,
    ),
    // The shared hypothesis and experiment loop (backlog 2e64b8a2) takes its
    // key from the caller: a route passes its request's, and the `experiment`
    // command, which holds none, passes `None` (NO_KEY_CLI).
    site(
        "crates/epigraph-engine/src/hypothesis_loop.rs",
        "create_experiment",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-engine/src/hypothesis_loop.rs",
        "submit_results",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-engine/src/hypothesis_loop.rs",
        "analyze",
        3,
        Signed,
    ),
    // The legacy ingest-marker backfill's creation records: written on the
    // maintenance DSN on behalf of a past ingest whose key this operator
    // does not hold, so unsigned (the reader trusts the guarded marker, not
    // a signature).
    site(
        "crates/epigraph-cli/src/operator/backfill_markers.rs",
        "batch_records",
        1,
        Unsigned(NO_KEY_CLI),
    ),
    site(
        "crates/epigraph-cli/src/decompose.rs",
        "persist_decomposition",
        1,
        Unsigned(NO_KEY_CLI),
    ),
    site(
        "crates/epigraph-cli/src/bin/dekg.rs",
        "handle_migrate",
        3,
        Unsigned(NO_KEY_CLI),
    ),
    site(
        "crates/epigraph-cli/src/rerank/core.rs",
        "create_edge",
        1,
        Unsigned(NO_KEY_CLI),
    ),
    // The ingest record's insert primitive: the key is the caller's (both
    // document walks pass theirs, checked per site above).
    // The evidence -> claim edges an evidence write creates in its own
    // transaction (backlog 2d60f619), signed with the transport's key.
    site(
        "crates/epigraph-db/src/repos/evidence.rs",
        "link_to_claims_signed_conn",
        1,
        Signed,
    ),
    // An importer's record that its source states another group's public claim
    // too, signed with the key its caller passes.
    site(
        "crates/epigraph-db/src/repos/external_identity.rs",
        "record_reassertion",
        1,
        Signed,
    ),
    // An external import's edge, symmetric or directed (backlog 16f30831),
    // signed with the key its caller passes.
    site(
        "crates/epigraph-db/src/repos/external_identity.rs",
        "import_edge_conn",
        2,
        Signed,
    ),
    site(
        "crates/epigraph-db/src/repos/claim_ingest.rs",
        "record_signed_conn",
        1,
        Unsigned(PRIMITIVE),
    ),
    site(
        "crates/epigraph-db/src/repos/analysis.rs",
        "persist_bundle",
        2,
        Signed,
    ),
    // Two sites: the `supersedes` edge and the acting agent's `AUTHORED` edge
    // (ruling R-23, merged from main), both emitted inside the supersede act.
    // The claim acts below sign with the request transport's key, passed in
    // (the MCP server's, the API's). NOT COUNTED by this register: an operator
    // CLI that passes `None` (the custodian supersede; the semantic-duplicate
    // sweep's marks), which needs the CLI-signer ruling (NO_KEY_CLI).
    site(
        "crates/epigraph-db/src/repos/claim.rs",
        "supersede_act_conn",
        2,
        Signed,
    ),
    site(
        "crates/epigraph-db/src/repos/claim.rs",
        "evolve_step_conn",
        1,
        Signed,
    ),
    // The legacy fuzzy-dedup identity backfill: its only caller is the
    // `backfill_dedup_identity_edges` operator CLI on the maintenance DSN, so
    // there is no transport key to sign with until operator CLIs get a signer.
    site(
        "crates/epigraph-db/src/repos/claim.rs",
        "backfill_legacy_dedup_identity_edges_conn",
        1,
        Unsigned(REPO_FOR_CLI),
    ),
    site(
        "crates/epigraph-db/src/repos/claim.rs",
        "consolidate_act_conn",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-db/src/repos/claim.rs",
        "mark_duplicate_act",
        1,
        Signed,
    ),
    // The retraction act's `retracted_by` edge (migration 398, backlog
    // 5f0c974a): attested at INSERT by the transport's key (the MCP server's,
    // the API's), as the dedup act's identity edge.
    site(
        "crates/epigraph-db/src/repos/claim_retraction.rs",
        "retract_act_conn",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-db/src/repos/edge.rs",
        "create",
        1,
        Unsigned(PRIMITIVE),
    ),
    site(
        "crates/epigraph-db/src/repos/edge.rs",
        "create_if_absent_conn",
        1,
        Unsigned(PRIMITIVE),
    ),
    // The matcher's any-state symmetric INSERT: its unsigned arm (the
    // unsigned `create_symmetric_if_absent_conn` delegates here with no key).
    site(
        "crates/epigraph-db/src/repos/edge.rs",
        "create_symmetric_if_absent_signed_conn",
        1,
        Unsigned(PRIMITIVE),
    ),
    site(
        "crates/epigraph-db/src/repos/edge.rs",
        "create_symmetric_if_absent_returning_signed_conn",
        1,
        Unsigned(PRIMITIVE),
    ),
    site(
        "crates/epigraph-db/src/repos/edge.rs",
        "create_symmetric_if_absent_oriented_signed_conn",
        1,
        Unsigned(PRIMITIVE),
    ),
    site(
        "crates/epigraph-db/src/repos/edge.rs",
        "create_symmetric_if_absent_row_signed_conn",
        1,
        Unsigned(PRIMITIVE),
    ),
    // The attested INSERT (ruling R-50): every signed twin's key path.
    site(
        "crates/epigraph-db/src/repos/edge_signature.rs",
        "insert_attested_conn",
        1,
        Signed,
    ),
    // The attested INSERT through migration 414's plan membership definer:
    // the digest and the v1 signature computed here, bound by the definer.
    site(
        "crates/epigraph-db/src/repos/edge_signature.rs",
        "insert_plan_members_by_definer_conn",
        1,
        Signed,
    ),
    // The same for a plan's own chain link (482's definer).
    site(
        "crates/epigraph-db/src/repos/edge_signature.rs",
        "insert_plan_claim_link_by_definer_conn",
        1,
        Signed,
    ),
    // The document ingest's writer of the edges a provenance read trusts
    // (`authored`, paper and agent `asserts`): the walks call it with their
    // `edge_signing_key()`, so their counts above are the edges they write
    // directly. The one body behind `create_ingest_written_edge_if_absent_conn`
    // and `create_ingest_author_edge_if_absent_conn`.
    site(
        "crates/epigraph-db/src/repos/ingest_written.rs",
        "write_ingest_edge_conn",
        1,
        Signed,
    ),
    // The operator's author replacement on an edge of its own, when the
    // replacing author's signed `authored` edge already existed.
    site(
        "crates/epigraph-db/src/repos/ingest_written.rs",
        "record_author_replacement_signed_conn",
        1,
        Signed,
    ),
    // Was `promote_if_pending`; the body moved into its connection form in the
    // raw-pool residual review, so a promote writes the matcher edge on the
    // decider's stamped transaction (the pool form is gone since migration 482). Same INSERT, same count. Signs with the deciding
    // transport's key (the MCP server's, the API's), passed in.
    site(
        "crates/epigraph-db/src/repos/match_candidate.rs",
        "promote_if_pending_conn",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-engine/src/matching/policy.rs",
        "write_edge",
        1,
        Unsigned(NO_KEY_ENGINE),
    ),
    site(
        "crates/epigraph-ingest-executor/src/authorship.rs",
        "record_caller_authorship",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-ingest-executor/src/workflow.rs",
        "execute_plan",
        // 3 + the plan's `executes` edges through migration 414's definer
        // (an existing public row in a group the caller does not write), and
        // its links out of a reused claim of another group (482's definer).
        5,
        Signed,
    ),
    site(
        "crates/epigraph-ingest-executor/src/workflow_steps.rs",
        "add_step_as",
        2,
        Signed,
    ),
    // Every chain link of `add_step` and the `step_follows` bridge between a
    // deleted step's neighbours (backlog 99f6dd92), signed with the entry
    // point's key like add_step's `executes` edge.
    site(
        "crates/epigraph-ingest-executor/src/workflow_steps.rs",
        "write_plan_link",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-mcp/src/server.rs",
        "record_auth_lineage",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-mcp/src/tools/claims.rs",
        "resolve_backlog_item",
        1,
        Signed,
    ),
    // The one document walk (the full and the spine ingests, backlog
    // 3716a30b; in the service crate since 15f37caf): its two unmarked edge writes (an unmapped plan edge and the
    // processed_by stamp), plus the ingest record after the paper's asserts
    // edge on the created and on the converged branch, and the operator's
    // author replacement record. The marked edges go through
    // `create_ingest_written_edge_if_absent_conn`, an author's through
    // `create_ingest_author_edge_if_absent_conn`.
    site(
        "crates/epigraph-service/src/ingest_walk.rs",
        "walk_document",
        5,
        Signed,
    ),
    // The same walk's claim-to-claim `decomposes_to` plan edge, under its own
    // savepoint so a root-attach refusal (DCR01) skips that one edge; signed
    // with the walk's key at INSERT.
    site(
        "crates/epigraph-service/src/ingest_walk.rs",
        "write_claim_link",
        1,
        Signed,
    ),
    site(
        "crates/epigraph-mcp/src/tools/link_alternative.rs",
        "do_link_alternative",
        1,
        Signed,
    ),
    // The directional and the symmetric arm, moved out of `do_link_epistemic`
    // into the write step it shares with `batch_link_epistemic` (backlog
    // 2ab4d695); both signed with the server's key at INSERT.
    site(
        "crates/epigraph-mcp/src/tools/link_epistemic.rs",
        "upsert_link_edge",
        2,
        Signed,
    ),
    // The directional references, and the symmetric `related_to` (backlog
    // 41d7b27a) through the symmetric writer; both signed at INSERT.
    site(
        "crates/epigraph-mcp/src/tools/link_hierarchical.rs",
        "do_link_hierarchical",
        2,
        Signed,
    ),
    site(
        "crates/epigraph-mcp/src/tools/perspectives.rs",
        "create_perspective",
        1,
        Signed,
    ),
    // The Rulings Docket record write (the item edge and the caller's
    // AUTHORED edge), moved from `epigraph-api`'s `routes/rulings_record.rs`
    // so the MCP docket tools run it too (backlog 3ed8be55); signed with the
    // front end's key at INSERT.
    site(
        "crates/epigraph-service/src/rulings_docket/record.rs",
        "write_record",
        2,
        Signed,
    ),
    // A docket ruling's `derived_from` links to the legacy ruling claims it
    // restates (backlog e1223f7a), on the ruling's transaction; signed with
    // the front end's key at INSERT.
    site(
        "crates/epigraph-service/src/rulings_docket/record.rs",
        "link_legacy",
        1,
        Signed,
    ),
    // The decision item an MCP agent files with its dossier: the caller's
    // AUTHORED edge on the new item, signed with the front end's key at
    // INSERT (backlog 3ed8be55).
    site(
        "crates/epigraph-service/src/rulings_docket/record.rs",
        "write_item",
        1,
        Signed,
    ),
    // The AUTHORED edge of a resolution claim (backlog 915dc064), on the act's
    // transaction; signed with the front end's key at INSERT.
    site(
        "crates/epigraph-service/src/resolutions.rs",
        "write_claim",
        1,
        Signed,
    ),
    // The claim write path's best-effort verb-edge emit, moved from the MCP
    // server's `claim_helper.rs` with backlog 371bd58a.
    site(
        "crates/epigraph-service/src/claims.rs",
        "emit_verb_edge_best_effort",
        1,
        Signed,
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn is_raw_insert(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    ["INSERT INTO EDGES", "INSERT INTO PUBLIC.EDGES"]
        .iter()
        .any(|pre| {
            upper.match_indices(pre).any(|(i, _)| {
                upper[i + pre.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            })
        })
}

/// The first `fn <ident>` on a code line, if any.
fn fn_name(code: &str) -> Option<&str> {
    let bytes = code.as_bytes();
    for (i, _) in code.match_indices("fn ") {
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            continue;
        }
        let rest = code[i + 3..].trim_start();
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let ident = &rest[..end];
        if ident
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return Some(ident);
        }
    }
    None
}

/// What one source file contributes: `fn -> (site count, the fn's code text)`.
#[derive(Default)]
struct FileScan {
    sites: BTreeMap<String, usize>,
    bodies: BTreeMap<String, String>,
}

fn scan_source(src: &str) -> FileScan {
    let mut out = FileScan::default();
    let mut current: Option<String> = None;
    let mut skip_depth: Option<i64> = None;
    let mut pending_cfg_test = false;
    for line in src.split('\n') {
        let t = line.trim();
        if let Some(depth) = skip_depth.as_mut() {
            *depth += line.matches('{').count() as i64 - line.matches('}').count() as i64;
            if *depth <= 0 {
                skip_depth = None;
            }
            continue;
        }
        if t.starts_with("//") {
            continue;
        }
        if t.starts_with("#[cfg(") && t.contains("test") {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test {
            pending_cfg_test = false;
            if t.starts_with("mod ") && t.ends_with('{') {
                skip_depth =
                    Some(line.matches('{').count() as i64 - line.matches('}').count() as i64);
                continue;
            }
        }
        let code = if line.contains('"') {
            line
        } else {
            line.split("//").next().unwrap_or("")
        };
        if !t.starts_with("let") {
            if let Some(name) = fn_name(code) {
                current = Some(name.to_string());
            }
        }
        let Some(func) = current.clone() else {
            continue;
        };
        let body = out.bodies.entry(func.clone()).or_default();
        body.push_str(code);
        body.push('\n');
        if CALLS.iter().any(|c| code.contains(c))
            || is_raw_insert(code)
            || DEFINER_EDGE_WRITERS.iter().any(|d| code.contains(d))
        {
            *out.sites.entry(func).or_default() += 1;
        }
    }
    out
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// `(file, fn) -> (count, body)` over every crate's `src/`.
fn measure() -> BTreeMap<(String, String), (usize, String)> {
    measure_files(&workspace_sources())
}

/// `(workspace-relative path, text)` for every `.rs` under every crate's
/// `src/`.
fn workspace_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut crates: Vec<_> = std::fs::read_dir(root.join("crates"))
        .expect("crates/")
        .flatten()
        .map(|e| e.path())
        .collect();
    crates.sort();
    let mut out = Vec::new();
    for krate in crates {
        let mut files = Vec::new();
        rs_files(&krate.join("src"), &mut files);
        for f in files {
            let rel = f
                .strip_prefix(&root)
                .expect("under the root")
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, std::fs::read_to_string(&f).expect("read source")));
        }
    }
    out
}

/// [`measure`] over given sources. A file inside a split module's directory
/// keys as the module's registered file (`source_files::module_key`), and the
/// sites of one `(file, fn)` key are SUMMED across files and their bodies
/// joined, exactly as two same-named fns in one file are, so a move never
/// overwrites a site.
fn measure_files(files: &[(String, String)]) -> BTreeMap<(String, String), (usize, String)> {
    let mut out: BTreeMap<(String, String), (usize, String)> = BTreeMap::new();
    for (rel, src) in files {
        let scan = scan_source(src);
        for (func, n) in scan.sites {
            let body = scan.bodies.get(&func).cloned().unwrap_or_default();
            let e = out
                .entry((source_files::module_key(rel), func))
                .or_default();
            e.0 += n;
            e.1.push_str(&body);
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The SQL text with `--` line comments removed (a migration's comments
/// mention functions and `INSERT INTO edges` freely).
fn strip_sql_comments(sql: &str) -> String {
    sql.split('\n')
        .map(|l| l.find("--").map_or(l, |i| &l[..i]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Count `INSERT INTO [public.]edges` (word-bounded, any case and spacing).
fn edge_inserts(sql: &str) -> usize {
    let words: Vec<String> = sql
        .split(|c: char| c.is_whitespace() || c == '(' || c == ';')
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    words
        .windows(3)
        .filter(|w| {
            w[0] == "insert" && w[1] == "into" && (w[2] == "edges" || w[2] == "public.edges")
        })
        .count()
}

/// The function name after a `FUNCTION` keyword at `at`, lower-cased and
/// without a `public.` prefix, and the byte offset just past it.
fn sql_name_at(lower: &str, at: usize) -> Option<(String, usize)> {
    let rest = &lower[at..];
    let skipped = rest.len() - rest.trim_start().len();
    let start = at + skipped;
    let end = lower[start..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '"'))
        .map_or(lower.len(), |i| start + i);
    let name = lower[start..end].replace('"', "");
    let name = name.strip_prefix("public.").unwrap_or(&name).to_string();
    (!name.is_empty()).then_some((name, end))
}

/// The dollar-quoted body that follows `from`: `(body start, body end, past
/// the closing quote)`.
fn dollar_body(sql: &str, from: usize) -> Option<(usize, usize, usize)> {
    let bytes = sql.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && is_ident_byte(bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'$' && !bytes[i + 1].is_ascii_digit() {
                let tag = &sql[i..=j];
                let close = sql[j + 1..].find(tag)? + j + 1;
                return Some((j + 1, close, close + tag.len()));
            }
        }
        i += 1;
    }
    None
}

/// Apply one migration file's `CREATE [OR REPLACE] FUNCTION` / `DROP FUNCTION`
/// statements, in order, to `live` (`function -> (migration, edge INSERTs)`).
fn apply_migration(live: &mut BTreeMap<String, (String, usize)>, file: &str, sql: &str) {
    let sql = strip_sql_comments(sql);
    let lower = sql.to_ascii_lowercase();
    let words: Vec<(usize, &str)> = {
        let mut out = Vec::new();
        let mut start = None;
        for (i, b) in lower.bytes().enumerate() {
            if is_ident_byte(b) {
                start.get_or_insert(i);
            } else if let Some(s0) = start.take() {
                out.push((s0, &lower[s0..i]));
            }
        }
        if let Some(s0) = start {
            out.push((s0, &lower[s0..]));
        }
        out
    };
    let mut skip_until = 0;
    for (k, (pos, word)) in words.iter().enumerate() {
        if *pos < skip_until || *word != "function" || k == 0 {
            continue;
        }
        let prev = words[k - 1].1;
        let prev2 = k.checked_sub(2).map(|i| words[i].1);
        let prev3 = k.checked_sub(3).map(|i| words[i].1);
        let create = prev == "create"
            || (prev == "replace" && prev2 == Some("or") && prev3 == Some("create"));
        let drop = prev == "drop";
        if !(create || drop) {
            continue;
        }
        let mut at = pos + word.len();
        if drop {
            // DROP FUNCTION [IF EXISTS] a(..), b(..) [CASCADE];
            let stmt_end = lower[at..].find(';').map_or(lower.len(), |i| at + i);
            let mut list = lower[at..stmt_end].trim_start().to_string();
            if let Some(rest) = list.strip_prefix("if exists") {
                list = rest.to_string();
            }
            let mut depth = 0i32;
            let mut item = String::new();
            for c in list.chars().chain(std::iter::once(',')) {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    ',' if depth == 0 => {
                        if let Some((name, _)) = sql_name_at(&item, 0) {
                            live.remove(&name);
                        }
                        item.clear();
                        continue;
                    }
                    _ if depth == 0 => item.push(c),
                    _ => {}
                }
            }
            skip_until = stmt_end;
            continue;
        }
        let Some((name, after)) = sql_name_at(&lower, at) else {
            continue;
        };
        at = after;
        let Some((body_start, body_end, past)) = dollar_body(&sql, at) else {
            continue;
        };
        let n = edge_inserts(&sql[body_start..body_end]);
        live.insert(name, (file.to_string(), n));
        skip_until = past;
    }
}

/// `function -> (migration, edge INSERTs)` for every SQL function whose LIVE
/// definition inserts into `edges`.
fn scan_migrations(files: &[(String, String)]) -> BTreeMap<String, (String, usize)> {
    let mut live = BTreeMap::new();
    for (file, sql) in files {
        apply_migration(&mut live, file, sql);
    }
    live.retain(|_, (_, n)| *n > 0);
    live
}

fn measure_migrations() -> BTreeMap<String, (String, usize)> {
    let dir = workspace_root().join("migrations");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("migrations/")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "sql"))
        .collect();
    files.sort();
    let files: Vec<(String, String)> = files
        .into_iter()
        .map(|p| {
            (
                p.file_name().expect("name").to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).expect("read migration"),
            )
        })
        .collect();
    scan_migrations(&files)
}

/// The SQL scanner: only the LIVE definition counts (a redefinition without
/// the INSERT, a DROP, and a drop-then-recreate in one file), comments and
/// one-shot statements are not writers, and a `$tag$` body is read.
#[test]
fn the_migration_scanner_tracks_each_functions_live_definition() {
    let files: Vec<(String, String)> = [
        (
            "001_a.sql",
            "-- CREATE FUNCTION public.commented() .. INSERT INTO edges\n\
             CREATE OR REPLACE FUNCTION public.f_kept(p uuid) RETURNS void LANGUAGE plpgsql AS $$\n\
             BEGIN INSERT INTO public.edges (source_id) VALUES (p); END $$;\n\
             CREATE FUNCTION g_redefined() RETURNS void AS $body$\n\
             BEGIN INSERT INTO edges(id) VALUES (gen_random_uuid()); END $body$ LANGUAGE plpgsql;\n\
             CREATE FUNCTION h_dropped() RETURNS void AS $$ BEGIN INSERT INTO edges (id) VALUES (1); END $$;\n\
             CREATE FUNCTION staging_only() RETURNS void AS $$ BEGIN INSERT INTO edges_staging (id) VALUES (1); END $$;\n\
             INSERT INTO edges (id) VALUES (gen_random_uuid());\n\
             DO $$ BEGIN INSERT INTO edges (id) VALUES (gen_random_uuid()); END $$;",
        ),
        (
            "002_b.sql",
            "CREATE OR REPLACE FUNCTION public.g_redefined() RETURNS void AS $$ BEGIN PERFORM 1; END $$;\n\
             DROP FUNCTION IF EXISTS public.h_dropped(), other(uuid);\n\
             DROP FUNCTION public.r_recreated(uuid);\n\
             CREATE FUNCTION public.r_recreated(p uuid) RETURNS void AS $$\n\
             BEGIN INSERT INTO edges (id) VALUES (p); INSERT INTO public.edges (id) VALUES (p); END $$;",
        ),
    ]
    .into_iter()
    .map(|(f, s)| (f.to_string(), s.to_string()))
    .collect();
    let live = scan_migrations(&files);
    assert_eq!(
        live.into_iter().collect::<Vec<_>>(),
        vec![
            ("f_kept".to_string(), ("001_a.sql".to_string(), 1)),
            ("r_recreated".to_string(), ("002_b.sql".to_string(), 2)),
        ]
    );

    // And the live tree is not vacuous: OPERATED_BY's writer is seen.
    assert!(
        measure_migrations().contains_key("epigraph_link_operator_body"),
        "the migration scanner no longer sees epigraph_link_operator_body"
    );
}

/// Everything wrong between a measurement and a register, as messages.
fn check(
    measured: &BTreeMap<(String, String), (usize, String)>,
    register: &[Site],
    db_measured: &BTreeMap<String, (String, usize)>,
    db_register: &[DbSite],
    high_water: usize,
) -> Vec<String> {
    let mut problems = Vec::new();

    let mut registered = BTreeMap::new();
    for s in register {
        let key = (s.file.to_string(), s.func.to_string());
        if registered.insert(key, s).is_some() {
            problems.push(format!("duplicate register entry {}::{}", s.file, s.func));
        }
    }

    for ((file, func), (n, body)) in measured {
        match registered.get(&(file.clone(), func.clone())) {
            None => problems.push(format!(
                "UNREGISTERED edge-emitting site {file}::{func} ({n} site(s)): sign the edges it \
                 creates with EdgeSignatureRepository::{SIGN_CALL} and register it Signed, or \
                 register it Unsigned with the reason it cannot sign"
            )),
            Some(s) => {
                if s.count != *n {
                    problems.push(format!(
                        "{file}::{func} has {n} edge-emitting site(s), registered {}: review the \
                         new or removed site and update the count",
                        s.count
                    ));
                }
                if s.status == CallerAttested {
                    problems.push(format!(
                        "{file}::{func} is registered CallerAttested, a status only a database \
                         function can hold: register it Signed or Unsigned"
                    ));
                }
                if s.status == Signed && !signs(body) {
                    problems.push(format!(
                        "{file}::{func} is registered Signed but no longer calls {SIGN_CALL} \
                         or a signed twin with its key"
                    ));
                } else if s.status == Signed {
                    for p in site_problems(body) {
                        problems.push(format!("{file}::{func} is registered Signed but {p}"));
                    }
                }
            }
        }
    }
    for s in register {
        if !measured.contains_key(&(s.file.to_string(), s.func.to_string())) {
            problems.push(format!(
                "STALE register entry {}::{}: the site is gone, remove the entry",
                s.file, s.func
            ));
        }
    }

    for (function, (migration, n)) in db_measured {
        match db_register.iter().find(|d| d.function == function) {
            None => problems.push(format!(
                "UNREGISTERED database edge writer {migration}::{function} ({n} INSERT(s) into \
                 edges): register it in DB_REGISTER with its signing status"
            )),
            Some(d) => {
                if d.migration != migration || d.count != *n {
                    problems.push(format!(
                        "database edge writer {function} is live in {migration} with {n} \
                         INSERT(s), registered {}/{}: a migration redefined it; review the new \
                         definition and update the entry",
                        d.migration, d.count
                    ));
                }
                if d.status == Signed {
                    problems.push(format!(
                        "database edge writer {function} is registered Signed, but no database \
                         function holds a key to sign with"
                    ));
                }
            }
        }
    }
    for d in db_register {
        if !db_measured.contains_key(d.function) {
            problems.push(format!(
                "STALE database register entry {}::{}: no live definition inserts into edges",
                d.migration, d.function
            ));
        }
    }

    let unsigned: usize = register
        .iter()
        .filter(|s| matches!(s.status, Unsigned(_)))
        .map(|s| s.count)
        .chain(
            db_register
                .iter()
                .filter(|d| matches!(d.status, Unsigned(_)))
                .map(|d| d.count),
        )
        .sum();
    if unsigned != high_water {
        problems.push(format!(
            "{unsigned} unsigned edge-emitting sites, UNSIGNED_SITES_HIGH_WATER says \
             {high_water}: lower it when a writer starts signing; raising it registers a new \
             unsigned writer, which is a reviewed act"
        ));
    }
    problems
}

#[test]
fn every_edge_emitting_site_is_registered_with_its_signing_status() {
    let problems = check(
        &measure(),
        REGISTER,
        &measure_migrations(),
        DB_REGISTER,
        UNSIGNED_SITES_HIGH_WATER,
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The body of the LAST `CREATE [OR REPLACE] FUNCTION [public.]<function>`
/// in `sql` (comments removed), or `None`.
fn function_body_in(sql: &str, function: &str) -> Option<String> {
    let sql = strip_sql_comments(sql);
    let lower = sql.to_ascii_lowercase();
    let at = ["create or replace function", "create function"]
        .iter()
        .flat_map(|c| {
            [
                format!("{c} public.{function}("),
                format!("{c} {function}("),
            ]
        })
        .collect::<Vec<_>>()
        .iter()
        .filter_map(|needle| lower.rfind(needle.as_str()).map(|i| i + needle.len()))
        .max()?;
    let (start, end, _) = dollar_body(&sql, at)?;
    Some(sql[start..end].to_string())
}

/// Whether a database writer's body INSERTs the attestation its caller
/// passed: the three attestation columns, each bound from its parameter.
fn binds_callers_attestation(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    ["content_hash", "signature", "signer_id"]
        .iter()
        .all(|c| lower.contains(c))
        && ["p_digest", "p_signature", "p_signer"]
            .iter()
            .all(|p| lower.contains(p))
}

/// A [`CallerAttested`] database writer must, in the definition the register
/// names, bind `content_hash` / `signature` / `signer_id` from its
/// `p_digest` / `p_signature` / `p_signer` parameters: the status says its
/// edges carry the calling transport's attestation, and a body that stopped
/// binding them would write unsigned edges under it. (A later migration that
/// redefines the function already trips the register's migration key.)
#[test]
fn every_caller_attested_db_writer_binds_its_callers_attestation() {
    let mut seen = 0;
    for d in DB_REGISTER.iter().filter(|d| d.status == CallerAttested) {
        seen += 1;
        let path = workspace_root().join("migrations").join(d.migration);
        let sql = std::fs::read_to_string(&path).expect("read the registered migration");
        let body = function_body_in(&sql, d.function)
            .unwrap_or_else(|| panic!("{}: no definition of {}", d.migration, d.function));
        assert!(
            binds_callers_attestation(&body),
            "{}::{} is registered CallerAttested but its body does not bind content_hash, \
             signature and signer_id from p_digest, p_signature and p_signer",
            d.migration,
            d.function
        );
    }
    assert!(seen > 0, "the CallerAttested register is not vacuous");
    // And the check is not vacuous: a body that inserts no attestation fails.
    let unsigned = "CREATE OR REPLACE FUNCTION public.f() RETURNS void LANGUAGE sql AS $$ \
                    INSERT INTO public.edges (id, source_id) VALUES (p_id, p_src) $$;";
    assert!(!binds_callers_attestation(
        &function_body_in(unsigned, "f").expect("the synthetic body")
    ));
    let signed = "CREATE FUNCTION f() RETURNS void AS $b$ INSERT INTO edges (content_hash, \
                  signature, signer_id) VALUES (p_digest, p_signature, p_signer) $b$;";
    assert!(binds_callers_attestation(
        &function_body_in(signed, "f").expect("the synthetic body")
    ));
}

/// The rules themselves, on a synthetic register (so each has a committed
/// test, not only the live tree, where no writer is `Signed` yet): a `Signed`
/// entry whose function does not call `sign_created_edge_conn` fails, one
/// that does passes, a count drift and an unregistered site fail, and the
/// high-water number must equal the register.
#[test]
fn the_register_rules_hold_on_a_synthetic_register() {
    let body_signing = format!("let id = EdgeRepository::create(..);\n{SIGN_CALL}(conn, ..);\n");
    let body_silent = "let id = EdgeRepository::create(..);\n".to_string();
    let measured: BTreeMap<(String, String), (usize, String)> = [
        (("a.rs".to_string(), "signs".to_string()), (1, body_signing)),
        (
            ("a.rs".to_string(), "stopped".to_string()),
            (1, body_silent),
        ),
    ]
    .into_iter()
    .collect();
    let register = [
        site("a.rs", "signs", 1, Signed),
        site("a.rs", "stopped", 1, Signed),
    ];
    let no_db = BTreeMap::new();
    assert_eq!(
        check(&measured, &register, &no_db, &[], 0),
        vec![format!(
            "a.rs::stopped is registered Signed but no longer calls {SIGN_CALL} or a signed \
             twin with its key"
        )]
    );

    // The INSERT-time way: a signed twin WITH the writer's key signs; the twin
    // alone (a `None` key) does not.
    let twin_keyed = "EdgeRepository::create_signed_conn(conn, server.edge_signing_key(), ..);\n";
    let twin_bare = "EdgeRepository::create_signed_conn(conn, None, ..);\n";
    assert!(signs(twin_keyed));
    assert!(!signs(twin_bare));
    assert!(signs(
        "let s = key.signer.sign_entity(SignedEntity::Edge, &digest);\n"
    ));

    // Per site: one of two sites reverting to the unsigned primitive, or one
    // passing a literal `None` key, fails although the body still names a
    // signed twin and a key; a key bound to a local passes.
    let keyed =
        "EdgeRepository::create_signed(\n    pool,\n    state.edge_signing_key(),\n    a,\n);\n";
    let reverted = format!("{keyed}let _ = EdgeRepository::create(\n    pool, a, \"claim\",\n);\n");
    let none_key = format!(
        "{keyed}EdgeRepository::create_if_not_exists_signed_conn(\n    &mut tx,\n    None,\n    a,\n);\n"
    );
    let local = "let k = Some(key);\nEdgeRepository::create_symmetric_if_absent_row_signed_conn(conn, k, a, json!({\"x\": 1}), b)\n";
    assert_eq!(site_problems(keyed), Vec::<String>::new());
    assert_eq!(site_problems(local), Vec::<String>::new());
    assert_eq!(
        site_problems(&reverted),
        vec!["site 2 calls the UNSIGNED primitive EdgeRepository::create".to_string()]
    );
    assert_eq!(
        site_problems(&none_key),
        vec![
            "site 2 passes a None key to EdgeRepository::create_if_not_exists_signed_conn"
                .to_string()
        ]
    );
    let multi: BTreeMap<(String, String), (usize, String)> =
        [(("m.rs".to_string(), "multi".to_string()), (2, reverted))]
            .into_iter()
            .collect();
    assert_eq!(
        check(&multi, &[site("m.rs", "multi", 2, Signed)], &no_db, &[], 0),
        vec![
            "m.rs::multi is registered Signed but site 2 calls the UNSIGNED primitive \
             EdgeRepository::create"
                .to_string()
        ]
    );

    let register = [
        site("a.rs", "signs", 1, Signed),
        site("a.rs", "stopped", 2, Unsigned("why")),
    ];
    let problems = check(&measured, &register, &no_db, &[], 1);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems[0].contains("has 1 edge-emitting site(s), registered 2"));
    assert!(problems[1].contains("2 unsigned edge-emitting sites"));

    let problems = check(&measured, &register[..1], &no_db, &[], 0);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("UNREGISTERED edge-emitting site a.rs::stopped"));

    // The database half: an unregistered function, a redefinition that moved
    // it to another migration, and a stale entry.
    let db: BTreeMap<String, (String, usize)> = [
        ("f_new".to_string(), ("200_new.sql".to_string(), 1)),
        ("f_moved".to_string(), ("201_redefine.sql".to_string(), 1)),
    ]
    .into_iter()
    .collect();
    let db_register = [
        DbSite {
            migration: "150_old.sql",
            function: "f_moved",
            count: 1,
            status: Unsigned("why"),
        },
        DbSite {
            migration: "150_old.sql",
            function: "f_gone",
            count: 1,
            status: Unsigned("why"),
        },
    ];
    let problems = check(&BTreeMap::new(), &[], &db, &db_register, 2);
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(problems[0].contains("database edge writer f_moved is live in 201_redefine.sql"));
    assert!(problems[1].starts_with("UNREGISTERED database edge writer 200_new.sql::f_new"));
    assert!(problems[2].starts_with("STALE database register entry 150_old.sql::f_gone"));
}

/// The scanner is not vacuous, and it ignores what is not a writer: it sees a
/// primitive call and a raw INSERT, attributes each to its function, skips a
/// comment mention, an `edges_staging` table and a `#[cfg(test)]` module, and
/// keeps each function's body so the Signed check has something to read.
#[test]
fn the_scanner_finds_writers_and_only_writers() {
    let src = r#"
/// A doc mention: EdgeRepository::create(..) is not a call.
pub async fn emits(conn: &mut PgConnection) {
    let id = EdgeRepository::create_if_not_exists_conn(
        conn, a, "claim", b, "claim", "supports", None, None, None,
    ).await?;
    EdgeSignatureRepository::sign_created_edge_conn(conn, id, signer, me).await?;
}

fn raw(pool: &PgPool) {
    sqlx::query("INSERT INTO public.edges (source_id) VALUES ($1)");
    sqlx::query("INSERT INTO edges_staging (source_id) VALUES ($1)");
}

fn quiet() {
    // EdgeRepository::create(pool, ..) in a comment
}

#[cfg(all(test, feature = "db"))]
mod tests {
    fn fixture() {
        sqlx::query("INSERT INTO edges (id) VALUES ($1)");
        let _ = EdgeRepository::create(pool, a, "claim", b, "claim", "x", None, None, None);
    }
}
"#;
    let scan = scan_source(src);
    assert_eq!(
        scan.sites.into_iter().collect::<Vec<_>>(),
        vec![("emits".to_string(), 1), ("raw".to_string(), 1)]
    );
    assert!(scan.bodies["emits"].contains(SIGN_CALL));
    assert!(!scan.bodies["raw"].contains(SIGN_CALL));

    // And the live tree: two sites this register must always see.
    let measured = measure();
    for key in [
        (
            "crates/epigraph-service/src/claims.rs",
            "emit_verb_edge_best_effort",
        ),
        (
            "crates/epigraph-db/src/repos/claim.rs",
            "supersede_act_conn",
        ),
    ] {
        assert!(
            measured.contains_key(&(key.0.to_string(), key.1.to_string())),
            "the scanner no longer sees {}::{}: it has gone vacuous",
            key.0,
            key.1
        );
    }
}

/// Splitting `repos/claim.rs` into a directory module (backlog 39955709)
/// measures exactly the same: every edge-emitting site in the moved code keys
/// under the registered path, and the register still holds. Fails on a
/// measurement keyed by the raw file path, or one that overwrites a key.
#[test]
fn splitting_the_claim_module_measures_the_same() {
    let files = workspace_sources();
    let split = source_files::split_module(&files, "crates/epigraph-db/src/repos/claim.rs");
    assert!(split
        .iter()
        .any(|(p, _)| p.ends_with("/repos/claim/split_probe.rs")));
    let measured = measure_files(&split);
    assert_eq!(measured, measure_files(&files));
    let problems = check(
        &measured,
        REGISTER,
        &measure_migrations(),
        DB_REGISTER,
        UNSIGNED_SITES_HIGH_WATER,
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
