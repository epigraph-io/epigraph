//! Source lint: in a handler that holds a `Viewer`, every database call that
//! does NOT receive that viewer is named and reviewed (backlog 4815dcf7,
//! `F-single-spend-handlers-unreviewed` in `docs/tenancy/progress.json`).
//!
//! # The gap this closes
//!
//! Every handler that takes `ViewerExtractor` spends its viewer at least once,
//! so "is the viewer used" is not a useful check. The defect is a viewer spent
//! on the WRONG read: `hypothesis_status` (B1) spent it on two scalars while
//! the claim content came from a raw-pool read, and `belief_at_time` (M5) had
//! the same shape. Both were found by reading the file. Nothing in the tree
//! could tell a handler whose viewer filters the read it returns from one whose
//! viewer filters a side read while the read that matters takes the pool alone.
//!
//! This lint makes that distinction mechanical. It does not try to decide
//! which call is "the content read", which a source scan cannot know. Instead
//! it enumerates, per handler, every database call whose arguments do not
//! name the viewer, and asserts that list EXACTLY against [`REVIEWED`]. A new
//! unviewed call in a viewer-holding handler, including a repo function called
//! without its viewer argument, fails the build until someone reads it and
//! registers it with a reason. Removing one fails too, until the register is
//! lowered, so the register cannot rot into folklore.
//!
//! # The population
//!
//! Every `fn` in `src/routes/` that holds a viewer: a handler (it destructures
//! `ViewerExtractor(<ident>)`) or a route helper a handler delegates to (it
//! takes an `<ident>: &Viewer` parameter, whatever the ident). A handler that
//! passes `&viewer` to a helper counts that call as viewed, so the helper's own
//! body is measured as well; its `&PgPool` and connection parameters are
//! database handles there. A helper declared inside a handler is measured once,
//! as itself. Viewer-holding code outside `src/routes/` is not in this
//! population: the repo layer and the MCP tools keep the same per-call
//! register in `epigraph-db/tests/visibility_lint.rs` and
//! `epigraph-mcp/tests/tool_viewer_is_spent.rs` (backlog ada8ee55).
//!
//! # What counts as a database call
//!
//! A call (function or method) whose argument list names, after comments are
//! removed and string contents blanked:
//!
//! * the raw pool: `state.db_pool`, or a local bound to it;
//! * a connection: `&mut *x` (a `ScopedRead`, `ScopedTx` or `Transaction`
//!   deref), or `&mut x` where `x` is a `let mut` (or an `if let` / `while
//!   let` `Ok(mut x)` / `Some(mut x)` / `Err(mut x)`) bound from a connection
//!   constructor (`read_as`, `write_as`, `begin_claim_write`, `begin_as`,
//!   `maintenance`, `Connection::begin`, `.begin()`, `.acquire()`), from
//!   `state`, or from another connection;
//! * a connection handed on BY VALUE as a bare argument (`Repo::finish(tx,
//!   id)`): any of the bindings above, or a by-value `let x` / `if let
//!   Ok(x)` whose right-hand side is a constructor call at bracket depth 0
//!   (not a block or `match` that used one). Handing it to a
//!   [`CONNECTION_FINISHERS`] callee (`drop`, `finish_scoped_read`), which
//!   only ends it, is not a call;
//! * `state` itself (`&state`, `state.clone()`): a helper handed the whole
//!   `AppState` can reach the pool;
//! * in a route helper, a parameter typed as a pool (`&PgPool`) or as a
//!   connection (`&mut PgConnection`, `ScopedRead`, `ScopedTx`, `Transaction`),
//!   passed bare or dereferenced.
//!
//! Plus `state.read_as` / `state.write_as` / `state.begin_claim_write`, receiver
//! calls on the pool (`state.db_pool.begin()`), and method calls on a repo
//! object built from the pool (`let r = MatchCandidateRepo::new(..)`).
//!
//! A call is VIEWED when its argument list spends the handler's viewer
//! variable as a WHOLE value: the bare identifier (`&viewer`, `viewer,`), or a
//! method that hands the whole viewer on ([`WHOLE_VIEWER_METHODS`]: `clone`,
//! `detach_scoped`, `splice`, `group_bind`, ..). A scalar projection
//! (`viewer.principal()`, `viewer.writable_groups()`) is NOT a spend: a
//! raw-pool read keyed on the caller's id filters nothing, which is exactly
//! the "viewer spent on an unrelated scalar" shape. For a `sqlx` chain (`sqlx::query(..).bind(..).fetch_one(conn)`)
//! the whole chain counts, and so does the `let` binding of a statement or SQL
//! string it reads (`let sql = viewer.splice(..)`), because that is where a
//! spliced predicate is spent.
//!
//! # A stamped connection is NOT a spend
//!
//! `ExperimentRepository::get_for_hypothesis(&mut *read, id)` runs on a
//! connection stamped with the viewer, and it is still registered. Stamping
//! gives the read row security under an application role and nothing else: no
//! in-query predicate, and no control at all on a table without row security
//! (`factors`, `experiments`, `methods`, `papers`). Whether that single layer
//! is enough is a per-site judgement, so it is a register entry, not a pass.
//!
//! # Labels
//!
//! A repo or helper call is labelled by its last two path segments
//! (`ClaimRepository::get_by_id`). A `sqlx` chain is labelled by its head, the
//! first word of its SQL and its terminal (`sqlx::query_as(SELECT).fetch_one`),
//! so swapping a write for a read in the same handler changes the label even
//! when the count stays the same.

use std::collections::BTreeMap;
use std::path::Path;

/// Every database call that does not receive the handler's viewer, per
/// viewer-holding handler, as measured and reviewed on **2026-10-26**, and
/// re-reviewed on **2026-10-29** for the viewer-holding code `origin/main`
/// gained since (merged at e0c1d482: the group routes' stamped connections,
/// BBA retraction, challenge resolution, the R-22 cache narrowing, the
/// workflow goal embedding).
///
/// The edge writes that moved to their signed variants (`EdgeRepository::
/// create*` and raw `INSERT INTO edges` -> `create*_signed*`) keep the reason
/// class of the call they replaced: the same write, with an attestation added,
/// on the same pool or connection.
///
/// Asserted as an exact multiset per handler. The comment above each group is
/// the review. Reason classes, used below:
///
/// * **gated** — the handler reads its target through the viewer first and
///   refuses (404) what the caller cannot read; the listed calls act on that
///   same target.
/// * **write** — the call writes (or locks) a row; read authority over the
///   target is established by the viewed call(s) before it, and write
///   authority is the database's (`WITH CHECK`) and the write-side registers'.
/// * **untenanted** — the table has no tenancy columns (`agents`, `methods`,
///   `behavioral_executions`,
///   `match_candidates`, `entities`, `claim_themes`, `graph_cluster_runs`,
///   `claim_encryption`, `atlas_layout_runs`, `atlas_layout_regions`,
///   `atlas_layout_themes`, `atlas_layout_theme_links`), or the read is the
///   public row of `readable_set_epochs`, or the caller's own membership.
///   `workflows` left this list with migration 183 (ruling R-74): a row
///   carries its plan's tenancy under forced row security, so a `workflows`
///   read is **stamped**, never untenanted. `experiments` and
///   `experiment_results` left it with migration 426 (backlog 75d6dd3c) on the
///   same footing: each row carries its parent's tenancy.
/// * **stamped** — runs on a connection stamped with this viewer, for an id
///   the viewer already read; row security filters it under an application
///   role.
/// * **no SQL** — handed `AppState` or a pool and runs no tenancy read
///   (embedding, config, a lifecycle switch).
/// * **narrows** — a filter over rows the handler already read through the
///   viewer (`derivation_scope::retain_for_cache`, ruling R-22: keep only the
///   rows a cache may fold): it can drop a row, never add one, and returns
///   nothing it was not given.
/// * **lifecycle** — the privatization lifecycle: the plan is loaded through
///   the viewer (`load_plan_for_actor`), authority is checked against the
///   plan's group, and the act then runs on the maintenance connection by
///   design.
/// * **open finding** — a known residual owned by the named entry in
///   `docs/tenancy/progress.json`; listed so it cannot grow unseen.
///
/// Do not add an entry to make the build pass. Read the call; if it reads
/// something the caller may not read, give it the viewer.
const REVIEWED: &[(&str, &str, &[&str])] = &[
    // gated (the activity's agent is one the caller speaks for) then write, on
    // the caller's stamped transaction; `activities` is untenanted.
    (
        "activities.rs",
        "complete_activity",
        &[
            "ActivityRepository::complete",
            "ActivityRepository::get_by_id",
        ],
    ),
    // gated (`speaks_for`) then write, on the caller's stamped transaction;
    // `activities` is untenanted.
    (
        "activities.rs",
        "create_activity",
        &["ActivityRepository::create"],
    ),
    (
        "activities.rs",
        "get_activity",
        &["ActivityRepository::get_by_id"],
    ),
    // authority: whether the viewer's principal is, or operates, one agent;
    // an allow or refuse over untenanted `agents` and operator links.
    (
        "activities.rs",
        "speaks_for",
        &["AgentRepository::speaks_for"],
    ),
    // stamped: the caller's own pending acts.
    (
        "admin_acts.rs",
        "list_acts",
        &["AdminActCeremony::list_mine"],
    ),
    // stamped + untenanted (backlog 54018ca1, migration 239; backlog
    // 6492de67, migration 252): `agent_keys` has no tenancy columns and no
    // row security; the route first refuses a caller who is neither the agent
    // nor an admin (`require_self_or_admin`), then reads the key and changes
    // its status or rotates it on ONE `write_as` transaction stamped with
    // this viewer, where 239's definers apply the same agent-or-admin gate
    // (AK03) in the database. On the admin override the admin audit row
    // (migration 112's definer, which re-checks the client grant) is written
    // on that same transaction.
    (
        "agent_keys.rs",
        "revoke_agent_key",
        &[
            "AgentKeyRepository::get_by_id",
            "AgentKeyRepository::update_status",
            "audit_admin_key_change",
        ],
    ),
    (
        "agent_keys.rs",
        "rotate_agent_key",
        &[
            "AgentKeyRepository::get_active_key",
            "AgentKeyRepository::rotate",
            "audit_admin_key_change",
        ],
    ),
    // stamped: a security-definer read that refuses a caller who is neither
    // the agent's operator nor an admin; agents are untenanted.
    (
        "agent_prompt_history.rs",
        "get_prompt_history",
        &[
            "AgentIdentityRepository::prompt_history_page",
            "AgentRepository::get_by_id",
        ],
    ),
    (
        "agent_prompt_history.rs",
        "get_prompt_history_blob",
        &["AgentIdentityRepository::prompt_history_blob"],
    ),
    // untenanted: the agent row; its claims are read through the viewer.
    ("agents.rs", "agent_claims", &["AgentRepository::get_by_id"]),
    // untenanted: the agent row; the two profile reads
    // (`AgentProfileRepository`) are viewer-spliced. stamped: the agent's name
    // through migration 309's disclosure on the handler's `read_as(viewer)`
    // connection; `redact_agent` is pure.
    (
        "agents.rs",
        "epistemic_profile",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentRepository::get_by_id",
            "epigraph_db::redact_agent",
        ],
    ),
    // stamped: `AgentDisclosureRepository::disclosure` runs on the handler's
    // `read_as(viewer)` connection and migration 309's
    // `epigraph_agent_disclosure` decides on that stamp (a definer that
    // applies its own audience), so the viewer is spent on the stamp.
    (
        "agents.rs",
        "get_agent_reputation",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentRepository::get_by_id",
        ],
    ),
    // stamped: every agent's `authored` edges lose the spelling of its name
    // unless the handler's `read_as(viewer)` session is privileged (review 2,
    // leaks#2: per-agent redaction was itself a marker); the edges themselves
    // were read under the viewer's splice. no table: `EdgeRepository::db_now`
    // (`SELECT now()`, the clock a retired edge is judged by).
    (
        "edges.rs",
        "claim_neighborhood",
        &[
            "AgentDisclosureRepository::redact_authored_edges",
            "EdgeRepository::db_now",
        ],
    ),
    (
        "edges.rs",
        "get_edge",
        &["AgentDisclosureRepository::redact_authored_edges"],
    ),
    (
        "edges.rs",
        "list_edges",
        &["AgentDisclosureRepository::redact_authored_edges"],
    ),
    // untenanted: the agent rows (`agents` is USING (true)); their name, ORCID
    // and ROR id are nulled through the stamped disclosure (migration 309,
    // `AgentDisclosureRepository::disclosure` on `read_as(viewer)`). stamped:
    // the human's identity links (migration 371), read through
    // `epigraph_agent_identity_links_of` on the same `read_as(viewer)`
    // connection, which withholds a link whose human the stamp may not see
    // named.
    // `merged_into` (migration 476) runs on the same stamped connection: the
    // definer answers an id only when that session may read both records.
    (
        "agents.rs",
        "get_agent",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentLookupRepository::linked_identities",
            "AgentRepository::get_by_id",
            "AgentRepository::merged_into",
        ],
    ),
    // stamped: the admin identity-unlink verb (migration 371) runs on the
    // handler's `write_as(viewer)` transaction; the definer reads the stamped
    // principal for its admin gate and returns only the link it ended.
    // `link_conn` takes the viewer itself.
    (
        "agents.rs",
        "unlink_agent_identity",
        &["AgentIdentityLinkRepository::unlink_conn"],
    ),
    // stamped: the author name correction (migration 556), as
    // `unlink_agent_identity`: the definer's admin gate reads the stamp.
    (
        "agents.rs",
        "correct_author_name",
        &["IngestAuthorRepository::correct_name_conn"],
    ),
    // stamped: `GET /agents/me` (backlog 076e94cc) reads only the principal's
    // OWN agent row, the one the token acts as, on `read_as(viewer)`; the id
    // comes from the viewer, never from the request, so there is no other
    // agent's name to disclose.
    ("agents.rs", "get_me", &["AgentRepository::get_by_id"]),
    // stamped: `GET /agents/author-naming` (backlog 95e46610) resolves the
    // named agent to its id on `begin_claim_write(viewer)`, always rolled back,
    // and returns the id alone. The idempotency record is the caller's own
    // (row security). The verdict is the one the packet submit gives the same
    // principal, `author_verdict` / `default_write` on the same transaction.
    (
        "agents.rs",
        "author_naming",
        &[
            "AgentRepository::author_binding",
            "AgentRepository::get_by_id",
            "AgentRepository::get_by_public_key",
            "SubmitIdempotencyRepository::find",
        ],
    ),
    // stamped: the verdict of `author_naming` above, on its rolled-back
    // transaction. Every call is a definer check of the NAMED author and the
    // caller, or of the stamp itself; only the verdict word is returned.
    (
        "agents.rs",
        "author_verdict",
        &[
            "AgentRepository::author_naming",
            "AgentRepository::human_of",
            "AgentRepository::human_of",
            "AgentRepository::human_of",
            "ClaimRepository::session_may_own_in",
        ],
    ),
    // stamped: as `author_verdict`. The resolution is the submit's, whose group
    // is compared with the viewer's writable groups and not returned.
    (
        "agents.rs",
        "default_write",
        &[
            "AgentRepository::require_submit_scopes",
            "AgentRepository::require_writer_authority",
            "ClaimRepository::resolve_write_decl",
            "ClaimRepository::session_may_own_in",
        ],
    ),
    // `create_agent` takes a viewer only for a find-hit's NAME: the stamped
    // disclosure (as `get_agent`) on `read_as(viewer)`. The create itself and
    // the optional login client run on one `AppState::write_as` transaction
    // stamped from it (backlog 97ae5b9c), gated by `agents:write` /
    // `claims:admin` as before.
    (
        "agents.rs",
        "create_agent",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentRepository::create_or_get_declaring_conn",
            "OAuthClientRepository::create_conn",
        ],
    ),
    // `update_agent` takes a viewer only for the profile opt-in (migration
    // 310): `set_profile_visibility_conn` runs on `AppState::write_as(viewer)`,
    // a transaction STAMPED from it, and writes the stamped principal's own
    // row, so the viewer is spent on the stamp. untenanted: the agent row
    // (`get_by_id`) and the profile-column write (`update`), on one transaction
    // stamped from the viewer. Its
    // `record_provenance` audit row spends the viewer on its own stamped
    // transaction (backlog 95c3f4fc). After review
    // (correctness#7) the response is redacted by the stamped disclosure on
    // `read_as(viewer)`, as `get_agent`'s.
    (
        "agents.rs",
        "update_agent",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentRepository::get_by_id",
            "AgentRepository::set_profile_visibility_conn",
            "AgentRepository::update",
        ],
    ),
    // untenanted, as `get_agent`: `get_by_public_key` (backlog 8946be59) reads
    // the one agent row holding the key on the caller's stamped read, and
    // that row's ORCID / ROR id are nulled through the viewer like the list's.
    (
        "agents.rs",
        "list_agents",
        &[
            "AgentDisclosureRepository::disclosure",
            "AgentDisclosureRepository::disclosure",
            "AgentRepository::count",
            "AgentRepository::count_by_label",
            "AgentRepository::get_by_public_key",
            "AgentRepository::list",
            "AgentRepository::list_by_label",
        ],
    ),
    // stamped (backlog 74feb76b): every call runs on ONE `AppState::write_as`
    // transaction stamped from the caller's viewer, so row security decides
    // each write against the caller's writable set. gated
    // (`ClaimRepository::get_by_id`) then write; `human_of` is an agents read;
    // the SELECT is an advisory lock. narrows: `retain_for_cache` filters the
    // BBAs just read through the viewer (`get_for_claim_frame`) to count the
    // rows the engine's viewed fold combined (backlog 735df6d7). write:
    // `insert_on` records the `claim.assessed` writer event (ids and booleans
    // only; the event list hides it from a reader who cannot read the claim);
    // the `claim_frames` INSERT, the global scoped belief and the WITHIN_FRAME
    // edge are best-effort under savepoints. write (backlog 840bc5ed):
    // `retract_conn` retires the caller's own pre-link assessment row, read
    // through the viewer (`get_for_claim_frame`); its definer decides on the
    // stamped session principal and audits it.
    // refusal: `refuse_unlisted_words_on_sealed_claim`, on the write transaction
    // after the claim's lock: whether this claim is sealed, a boolean read under
    // row security, never a row.
    (
        "assess.rs",
        "assess_claim",
        &[
            "AgentRepository::human_of",
            "AgentRepository::human_of",
            "EventRepository::insert_on",
            "MassFunctionRepository::retract_conn",
            "MassFunctionRepository::store_in_slot",
            "ScopedBeliefRepository::upsert",
            "belief::create_edge_under_savepoint",
            "derivation_scope::retain_for_cache",
            "sealed_bba::refuse_unlisted_words_on_sealed_claim",
            "sqlx::query(INSERT).execute",
            "sqlx::query(SELECT).execute",
        ],
    ),
    // disclosure on the caller's stamped `read_as` connection
    // (`AgentDisclosureRepository::names`): the name each agent of the leaf is
    // shown under to the session, after the viewer's own reads chose the nodes.
    ("atlas_maps.rs", "served_level", &["label_agents"]),
    // stamped (backlog 8a168dd6): the read runs on `AppState::read_as` with the
    // caller's viewer; `security_events` has no in-query viewer predicate, so
    // row security (`security_events_read`) is the filter, by design.
    (
        "audit.rs",
        "query_security_events",
        &["SecurityEventRepository::query"],
    ),
    // stamped: the write transaction is stamped from the caller's viewer, and
    // the retract / un-retract definer (migration 184) selects the BBA only
    // when it is public or owned by a group in the session's read set, so an
    // unreadable BBA is the missing-id 404; the cache refresh is viewed.
    (
        "bba_retract.rs",
        "retract_bba",
        &["MassFunctionRepository::retract_conn"],
    ),
    (
        "bba_retract.rs",
        "unretract_bba",
        &["MassFunctionRepository::unretract_conn"],
    ),
    // write (backlog 97ae5b9c): `frames` has no owner, so the viewer is spent on
    // the stamp of the one `AppState::write_as` transaction both calls run on.
    (
        "belief.rs",
        "create_frame",
        &[
            "EventRepository::publish_or_log_conn",
            "FrameRepository::create",
        ],
    ),
    // write (backlog 97ae5b9c): as `create_frame`, for a context.
    (
        "context.rs",
        "create_context",
        &["ContextRepository::create"],
    ),
    // gated (parent frame) then write.
    (
        "belief.rs",
        "refine_frame",
        &["FrameRepository::create_refinement"],
    ),
    // gated (the claim is read through the viewer on the write transaction
    // first); the reads are the gated claim's own columns, its agent's
    // properties (agents), neighbour truth values for ids that came from
    // viewer-filtered edges, and best-effort derived rows (the silence
    // alarm) that reach no response field. no table: `EdgeRepository::db_now`
    // (`SELECT now()`, the clock a retired neighbour edge is judged by).
    // narrows: the source count
    // keeps only the cache-admissible rows of `get_for_claim_frame`, read
    // through the viewer just before it. write (backlog 8fcc36a0): the
    // submission's events INSERT into `events` (no tenancy columns; an
    // insert is open to every session, readers are filtered by payload) and read
    // nothing: `contradiction.predicted` on the write transaction, the rest
    // through `record_event` after the commit.
    // refusal: `refuse_unlisted_words_on_sealed_claim`, on the write transaction
    // after the claim's lock: whether this claim is sealed, a boolean read under
    // row security, never a row.
    (
        "belief.rs",
        "submit_evidence",
        &[
            "ConflictDensityRepository::for_frames",
            "EdgeRepository::db_now",
            "EventRepository::publish_or_log_conn",
            "MassFunctionRepository::store_with_perspective",
            "ScopedBeliefRepository::upsert",
            "create_edge_under_savepoint",
            "create_edge_under_savepoint",
            "create_edge_under_savepoint",
            "create_edge_under_savepoint",
            "create_edge_under_savepoint",
            "create_edge_under_savepoint",
            "derivation_scope::retain_for_cache",
            "record_event",
            "record_event",
            "record_event",
            "record_event",
            "record_event",
            "record_event",
            "record_event",
            "record_event",
            "sealed_bba::refuse_unlisted_words_on_sealed_claim",
            "sqlx::query(INSERT).execute",
            "sqlx::query_as(SELECT).fetch_all",
            "sqlx::query_as(SELECT).fetch_all",
            "sqlx::query_as(SELECT).fetch_optional",
            "sqlx::query_as(SELECT).fetch_optional",
            "sqlx::query_scalar(SELECT).fetch_optional",
        ],
    ),
    // gated: the claim is locked through the viewer first, and every BBA and
    // community the folds read takes the viewer. The membership lock reads
    // `community_members` (no row security: ids only, none returned); the
    // write is each scope's fold, or the delete of one that has nothing left to
    // fold, on the stamped transaction.
    (
        "belief.rs",
        "write_scoped_beliefs",
        &[
            "CommunityRepository::lock_communities_of_perspective",
            "ScopedBeliefRepository::delete_fold",
            "ScopedBeliefRepository::upsert",
        ],
    ),
    // gated (`ChallengeRepository::admission_of`) then write.
    // The sealed claim's rule asks whether the CALLER holds a key share of the
    // sealing group; it runs on the stamped transaction, on the claim the
    // viewer has read.
    (
        "challenge.rs",
        "submit_challenge",
        &[
            "ChallengeRepository::create",
            "EventRepository::publish_or_log_conn",
            "epigraph_db::refuse_challenge_of_unopened_conn",
        ],
    ),
    // no SQL: `ChallengeWithdrawal::decide` classifies the row the handler
    // read through its viewer (`ChallengeRepository::get`) against the
    // caller. The read and the `{WRITABLE}`-spliced withdrawal both take the
    // viewer.
    (
        "challenge.rs",
        "withdraw_challenge",
        &["ChallengeWithdrawal::decide"],
    ),
    // write: claim_visibility.rs (docs/tenancy/claim-visibility-controls.md).
    // The publicize, share and narrow handlers hand their viewer to
    // `epigraph_engine::visibility_act` (the act plus the moved claims'
    // cached-belief refold, migration 215; for narrow, 396's definer and the
    // revisions left behind), so they have no unviewed call.
    // The two default-group handlers (206's `me`, 209's `:id`) pass their
    // viewer to `set_default_for`, which spends it on `write_as` and calls 209's
    // setter definer on that stamped transaction; the definer decides whether
    // the caller is the agent or its live operator. `writable_teams` reports
    // the agent's teams back.
    (
        "claim_visibility.rs",
        "set_default_for",
        &[
            "ClaimRepository::set_agent_default_conn",
            "ClaimRepository::writable_teams",
        ],
    ),
    // untenanted: the caller's own LIVE membership (backlog f712db53: the
    // live-membership definer, asked on the connection stamped from this
    // viewer, whose principal is the agent asked about), and the seal record
    // of a claim already read through the viewer.
    (
        "claims.rs",
        "get_claim",
        &[
            "ClaimEncryptionRepository::get_by_claim_id_conn",
            "GroupMembershipRepository::is_member_conn",
        ],
    ),
    (
        "claims.rs",
        "list_claims",
        &[
            "ClaimEncryptionRepository::get_by_claim_id_conn",
            "GroupMembershipRepository::is_member_conn",
        ],
    ),
    // gated (`write_target_of`, for every caller since backlog 4073bbb6: the
    // unfiltered `sqlx::query_scalar(SELECT)` owner read is gone) then write;
    // the in-transaction viewer re-fetch still re-checks it
    // (F-write-authz-reads-unfiltered). Every write is on the caller's
    // `AppState::write_as` transaction since backlog 7c2a0b36 (the non-admin
    // branch's `db_pool.begin` is gone).
    (
        "claims.rs",
        "patch_claim",
        &[
            "ClaimRepository::admin_patch_claim_conn",
            "ClaimRepository::patch_claim_atomic_conn",
            "WriteRecord::claim_patched",
        ],
    ),
    // gated (`write_target_of`, viewed) then write, on one transaction stamped
    // from the caller's viewer (backlog a2d3e945): the two `_conn` updates and
    // the properties UPDATE run on that stamp, which `claims_tenancy`'s WITH
    // CHECK decides; provenance on its own caller-stamped transaction since
    // backlog 95c3f4fc (`record_provenance`), as `create_claim`'s.
    (
        "claims.rs",
        "update_claim",
        &[
            "ClaimRepository::set_properties_conn",
            "ClaimRepository::update_trace_id_conn",
            "ClaimRepository::update_truth_value_conn",
        ],
    ),
    // gated (`write_target_of`) then write, stamped from the author's viewer on
    // the audited admin path.
    (
        "claims.rs",
        "update_labels",
        &[
            "ClaimRepository::admin_patch_claim_conn",
            "ClaimRepository::update_labels_conn",
            "state.write_as",
        ],
    ),
    // write (backlog 67c905a3): on the transaction stamped from the caller's
    // viewer, after the two viewed reads (`bridge_edges`,
    // `bridge_paragraphs`). `insert_bridge_run` writes the run, its clusters
    // and one membership row per paragraph those reads returned; a membership
    // row inherits its paragraph's tenancy, so `WITH CHECK` refuses (42501,
    // answered 403) a paragraph the caller may not write. `gc_bridge_runs`
    // deletes old `louvain_bridge` runs (`graph_cluster_runs`, untenanted)
    // and their orphaned clusters / memberships (owner-scoped DELETE).
    (
        "clusters.rs",
        "build_from_bridges",
        &[
            "ClusterRunRepository::gc_bridge_runs",
            "ClusterRunRepository::insert_bridge_run",
        ],
    ),
    // write, on a transaction stamped from the viewer: the caller's principal is
    // the community's creator (one `groups` insert, no read), and its `community.formed` event (one `events` insert,
    // backlog 8fcc36a0; `events` accepts an insert from every session, readers
    // are filtered by `EventRepository::list` and its row policy, 538).
    (
        "community.rs",
        "create_community",
        &[
            "CommunityRepository::create",
            "EventRepository::publish_or_log_conn",
        ],
    ),
    // gated (community and perspective) then write. The membership write is a
    // SECURITY DEFINER function on a transaction stamped from this viewer
    // (`membership_tx`); the principal argument names the actor, and the
    // function checks it against the stamped one.
    (
        "community.rs",
        "add_member",
        &[
            "CommunityRepository::add_member",
            "EdgeRepository::create_signed_conn",
        ],
    ),
    (
        "community.rs",
        "remove_member",
        &["CommunityRepository::remove_member"],
    ),
    // narrows: an `apply` run keeps the cache-admissible rows of the BBAs it
    // read through the viewer (`get_for_claims`); a read-only run filters them
    // through the viewer instead (`retain_for_viewer`, viewed).
    (
        "computation.rs",
        "bp_seed_rows",
        &["derivation_scope::retain_for_cache"],
    ),
    // stamped / write (backlog 30c84267): ONE `write_as` transaction. Both
    // claims are first read with the viewer (`require_readable_claims`,
    // `admission_of`); the resolution itself, claim and challenge both, is
    // `epigraph_service::resolutions::resolve`, which receives the viewer.
    // `learning_events` and `events` have no tenancy columns, and their row
    // policies (538) accept an insert from a session that is not elevated.
    // The sealed claim's rule asks whether the CALLER holds a key share of the
    // sealing group; it runs on the stamped transaction, on the claim the
    // viewer has read.
    (
        "conflicts.rs",
        "resolve_conflict",
        &[
            "EventRepository::publish_or_log_conn",
            "LearningEventRepository::insert",
            "epigraph_db::refuse_challenge_of_unopened_conn",
        ],
    ),
    // stamped: the frame-density aggregate behind `silence_alarms` takes no
    // viewer (counts only, no row content) and runs on the caller's `read_as`
    // connection, so row security scopes its counts; the content read beside
    // it receives the viewer (`high_conflict_claims`).
    (
        "conflicts.rs",
        "scan_conflicts",
        &["ConflictDensityRepository::scan"],
    ),
    // stamped: the same aggregate as `scan_conflicts`, on the caller's
    // `read_as` connection (backlog 30c84267).
    (
        "conflicts.rs",
        "silence_check",
        &["ConflictDensityRepository::scan"],
    ),
    // gated then write: `counterfactual_scenarios` is untenanted; both claims
    // are read with the viewer on the same transaction (backlog 30c84267).
    (
        "conflicts.rs",
        "store_counterfactuals",
        &["CounterfactualRepository::store"],
    ),
    // gated (`ClaimRepository::get_by_id`) then write; agents are untenanted.
    // The read, its tenancy (through the viewer, for the writer-only rule on
    // a private convention, backlog 5b98b7ce), the principal agent
    // get-or-create, the refuting evidence with its signed `refutes` edge
    // (backlog 2d60f619) and the labels read are ONE
    // transaction stamped with the caller's viewer (`state.write_as(&viewer,
    // ..)`, passed as `&mut *tx`): the evidence and edge triggers and WITH
    // CHECK decide the write. The truth update is on it too (backlog d7368e01),
    // and only for a writer of the convention's owner group. The new agent takes
    // the kind of the OAuth client it stands for (backlog 9d4673a0):
    // `get_by_id_conn` reads that client by the token's own `owner_id`, only for
    // its `client_type`, and nothing of it is returned.
    (
        "conventions.rs",
        "forget_convention",
        &[
            "AgentRepository::create_conn",
            "AgentRepository::create_signer_conn",
            "AgentRepository::get_by_public_key",
            "ClaimRepository::update_truth_value",
            "EvidenceRepository::create",
            "OAuthClientRepository::get_by_id_conn",
            "sqlx::query_scalar(SELECT).fetch_optional",
        ],
    ),
    // stamped + write (backlog 1c822492): every statement runs on ONE
    // transaction from `state.write_as(&viewer, ..)`, passed as `&mut tx`, so
    // the claims / evidence / edges triggers and `WITH CHECK` decide each row
    // by the caller's writable set. The caller authors the convention: its
    // agent row (`get_by_id`, agents are untenanted) supplies the key, and
    // `default_decl_for_author` (a definer) names its home group. None of
    // these reads anything for display. The embed after the commit goes
    // through `AppState::embed_claim_as`, which receives the viewer.
    (
        "conventions.rs",
        "learn_convention",
        &[
            "AgentRepository::get_by_id",
            "ClaimRepository::create_signed_reporting_conn",
            "ClaimRepository::default_decl_for_author",
            "ClaimRepository::update_labels_conn",
            "ClaimRepository::update_trace_id_conn",
            "EdgeRepository::create_signed_conn",
            "EvidenceRepository::create",
            "ReasoningTraceRepository::create",
        ],
    ),
    // The source is read through the viewer. The copy, its labels and edges
    // are ONE transaction stamped with the sharer's viewer (backlog d7368e01),
    // so the claims trigger and WITH CHECK decide the write; the writable team
    // comes from a definer bound to that principal.
    (
        "conventions.rs",
        "share_skill",
        &[
            "AgentRepository::get_by_id",
            "ClaimRepository::create_strict_signed",
            "ClaimRepository::lock_content_hash_agents",
            "ClaimRepository::resolve_visibility_choice",
            "ClaimRepository::update_labels_conn",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
        ],
    ),
    // stamped + write (backlog 04c02296): the transaction is stamped from the
    // caller's viewer (`AppState::write_as`), and migration 208's countersign
    // definer reads the caller from that session principal, acts only on
    // authorship rows naming the caller (or an agent it is the live operator
    // of) and returns only those rows' ids; it reads nothing for display.
    // stamped (backlog 34864fb5): `PaperRepository::resolve_merged_conn` reads
    // one id on that same stamp, and migration 406's redirect answers it only
    // to a session that may read both the merged paper and the surviving one.
    (
        "countersign.rs",
        "countersign_authorship",
        &[
            "CountersignRepository::countersign_conn",
            "PaperRepository::resolve_merged_conn",
        ],
    ),
    // untenanted: match_candidates rows. A promote or reject first reads the
    // candidate through the viewer (`get_readable_conn`: both claims readable);
    // the unviewed reads are `retire`'s (`claims:admin`) and the read-back of a
    // row just decided.
    (
        "cross_source.rs",
        "decide_candidate",
        &[
            "MatchCandidateRepo::get_conn",
            "MatchCandidateRepo::get_conn",
            "MatchCandidateRepo::get_conn",
            "MatchCandidateRepo::promote_if_pending_conn",
            "MatchCandidateRepo::reject_if_pending_conn",
            "admin_cascade::record_deferral",
        ],
    ),
    // `get_cross_source_matches` and `list_candidates` are gone from this
    // table: both read through `MatchCandidateRepo::*_conn` on their stamped
    // connection now, so neither constructs a repo over the raw pool.
    // gated: the frame and (since backlog 4815dcf7) the claim are read through
    // the viewer before the binding is written.
    (
        "crud.rs",
        "assign_claim_to_frame",
        &["FrameRepository::assign_claim"],
    ),
    // gated / write (backlog 75d6dd3c): each concluded claim is read through the
    // viewer first (`require_readable_claim`, 404); the analysis and its edges
    // are written on one `AppState::write_as` transaction, where the row
    // policies admit them only into a group the caller writes (migration 472).
    // An analysis of several groups' private claims is the agent's own group's,
    // so the same transaction then asks which of those claims the session does
    // not write, and any one is a 403 with nothing written.
    (
        "crud.rs",
        "create_analysis",
        &[
            "AnalysisRepository::persist_bundle",
            "ClaimRepository::private_claims_not_writable_on_session",
        ],
    ),
    // stamped / write (backlog 73d4f7ff): the claim's viewer-spliced
    // pre-read, the author-key read (agents are untenanted), the evidence with
    // its `supports` edge and the best-effort `DERIVED_FROM` edge run on ONE
    // `AppState::write_as` transaction, so the database decides the
    // evidence's owner (migration 114) and refuses what the caller may not
    // attach. Provenance is the audit-trail append, on its own transaction
    // stamped from the viewer (backlog 95c3f4fc).
    (
        "crud.rs",
        "create_evidence",
        &[
            "AgentRepository::get_by_id",
            "EvidenceRepository::create",
            "belief::create_edge_under_savepoint",
        ],
    ),
    // stamped / write (backlog f64cf9c6): the author is the caller; the
    // claim's viewer-spliced pre-read, the trace and its best-effort edge run
    // on ONE `AppState::write_as` transaction, so the database decides the
    // trace's owner (`reasoning_traces_attach_writer`) and refuses what the
    // caller may not write. Provenance is the audit-trail append, on its own
    // transaction stamped from the viewer (backlog 95c3f4fc).
    (
        "crud.rs",
        "create_reasoning_trace",
        &[
            "ReasoningTraceRepository::create",
            "belief::create_edge_under_savepoint",
        ],
    ),
    // untenanted: claim_themes; the centroid is computed from viewer-filtered
    // claims (`set_centroid_from_claims`).
    (
        "crud.rs",
        "create_theme_with_centroid",
        &[
            "ClaimThemeRepository::bulk_assign",
            "ClaimThemeRepository::create",
            "ClaimThemeRepository::set_centroid",
            "ClaimThemeRepository::update_count",
        ],
    ),
    // gated (the claim's embedding is read through the viewer, and an
    // unreadable claim is skipped) then theme reads on the caller's `read_as`
    // connection. Both writes receive the viewer and run on its `write_as`
    // transaction (backlog d7368e01), so they are not listed.
    (
        "crud.rs",
        "reassign_claim",
        &[
            "ClaimThemeRepository::find_similar_themes_at_dim",
            "sqlx::query(SELECT).fetch_optional",
        ],
    ),
    // `update_evidence` is gone from this table: the viewer gates the update
    // itself, and since backlog 95c3f4fc its provenance row is written on a
    // transaction stamped from that viewer (`record_provenance`).
    // gated: as assign_claim_to_frame (the claim is read through the viewer
    // before the frame is found or created and the binding written).
    (
        "crud.rs",
        "upsert_cluster",
        &["FrameRepository::assign_claim", "FrameRepository::create"],
    ),
    // write on a transaction stamped with the caller's viewer: the endpoint
    // existence checks run on it, and the edge trigger and WITH CHECK decide
    // the write. `AgentRepository::speaks_for` is an authority check, not a
    // read of tenant content: is the caller the agent an asserts/AUTHORED
    // edge comes from, or its human through a live binding (migration 149's
    // binding records, identity data every session reads). write: the
    // `edge.added` event and the edge's `provenance_log` row, appended on that
    // transaction (`WriteRecord`, backlogs 8fcc36a0, 49efaec1).
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "edges.rs",
        "create_edge_core",
        &[
            "AgentRepository::speaks_for",
            "CandidateStateRepository::arm_candidate_writes",
            "CandidateStateRepository::disarm_candidate_writes",
            "EdgeRepository::create_if_not_exists_signed_conn",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_symmetric_if_absent_row_signed_conn",
            "EdgeRepository::owned_by_session",
            // backlog d24e7189: the unconditional arm's dedup question, on the
            // same stamped transaction: does this link wait for review?
            "EdgeRepository::refuse_waiting_claim_link_conn",
            "WriteRecord::edge_created",
            // backlog b4c2fc2f: the compound-target decomposition test for a
            // `contradicts` / `refutes` edge, read on the caller-stamped
            // transaction before any write, over a target the handler has
            // already read through the viewer.
            "decide",
            "entity_exists",
            "entity_exists",
            "is_valid_entity_type",
            "is_valid_entity_type",
            "valid_entity_type_names",
            "valid_entity_type_names",
            "epigraph_db::withhold_link_words_conn",
        ],
    ),
    // gated (both claims through the viewer) then write.
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "edges.rs",
        "create_hierarchical_edge",
        &[
            "EdgeRepository::create_if_not_exists_signed_conn",
            "EdgeRepository::owned_by_session",
            "epigraph_db::withhold_link_words_conn",
        ],
    ),
    // gated (`EdgeRepository::refusal_for`) then write; the `edge.deleted`
    // event and the `provenance_log` row are appended on the same transaction
    // (backlogs 8fcc36a0, 49efaec1).
    (
        "edges.rs",
        "delete_edge",
        &[
            "EdgeRepository::retract_by_id",
            "EdgeRepository::withdraw_edge_bbas_conn",
            "WriteRecord::edge_deleted",
        ],
    ),
    // write: the `edge.updated` / `edge.retired` events and the
    // `provenance_log` row are appended on the patch's transaction (backlogs
    // 8fcc36a0, 49efaec1). stamped: the response's author record, as in
    // `list_edges`; no SQL: `slice::from_mut`.
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "edges.rs",
        "patch_edge",
        &[
            "AgentDisclosureRepository::redact_authored_edges",
            "EdgeRepository::update_valid_to_and_properties",
            "EdgeRepository::withdraw_edge_bbas_conn",
            "WriteRecord::edge_patched",
            "epigraph_db::withhold_patched_link_words_conn",
            "slice::from_mut",
        ],
    ),
    // gated (both claims through the viewer) then write.
    // no words: on a sealed end only the listed wordless properties stay; the
    // helper reads which end is sealed, on the write's transaction, and answers
    // a boolean.
    (
        "edges.rs",
        "relate_claims",
        &[
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            "WriteRecord::edge_created",
            "epigraph_db::withhold_link_words_conn",
        ],
    ),
    // gated (`require_writable_targets`) then write.
    (
        "entities.rs",
        "batch_create_mentions",
        &["TripleRepository::batch_create_mentions"],
    ),
    (
        "entities.rs",
        "batch_create_triples",
        &["TripleRepository::batch_create_triples"],
    ),
    // untenanted: entities, on a transaction stamped with the caller's viewer.
    (
        "entities.rs",
        "create_entity",
        &["EntityRepository::upsert"],
    ),
    (
        "entities.rs",
        "entity_neighborhood",
        &["EntityRepository::get"],
    ),
    (
        "entities.rs",
        "query_triples",
        &[
            "EntityRepository::find_by_name_and_type",
            "EntityRepository::find_by_name_and_type",
        ],
    ),
    // gated (operator ruling R-51: `require_experiment_hypothesis` reads the
    // experiment's hypothesis through the viewer, requires it writable and the
    // result to belong to `:eid`) then the shared loop's write (backlog
    // 2e64b8a2) on that result row (its experiment's tenancy since 426), on
    // the caller's stamped transaction (backlog 30c84267).
    (
        "experiment_loop.rs",
        "add_measurements",
        &["hypothesis_loop::add_measurements"],
    ),
    // gated (R-51: `require_hypothesis` reads the body's hypothesis through
    // the viewer and requires it writable) then write: the shared loop's
    // experiment row (its hypothesis's tenancy since migration 426) and its
    // `tests_hypothesis` edge onto that hypothesis, on ONE stamped transaction
    // (backlog 30c84267). `analyze_result`, `promote_hypothesis` and
    // `hypothesis_status` hand the loop their viewer and have no row; what the
    // loop does with it is `epigraph-engine/tests/viewer_calls_register.rs`'s.
    (
        "experiment_loop.rs",
        "create_experiment",
        &["hypothesis_loop::create_experiment"],
    ),
    // gated: `hypothesis_target_of` reads the experiment's hypothesis through
    // the viewer first, on the same stamped connection, whose row policy also
    // filters the row (migration 426).
    (
        "experiment_loop.rs",
        "get_experiment",
        &["ExperimentRepository::get"],
    ),
    // gated (`require_hypothesis`, read access), then read under the
    // row policy: since migration 426 experiments carry their hypothesis's
    // tenancy, and the hypothesis they list under was read through the viewer
    // first.
    (
        "experiment_loop.rs",
        "list_experiments",
        &["ExperimentRepository::get_for_hypothesis"],
    ),
    // gated (R-51: `require_experiment_hypothesis`, write access) then write
    // on the experiment row (its hypothesis's tenancy since migration 426).
    (
        "experiment_loop.rs",
        "start_experiment",
        &["hypothesis_loop::start_experiment"],
    ),
    // gated (R-51: `require_experiment_hypothesis`, write access) then the
    // shared loop's writes on rows carrying the hypothesis's tenancy (since
    // migration 426): the result, its `result_of` edge to the experiment, and
    // the experiment's status, on ONE stamped transaction (backlog 30c84267).
    (
        "experiment_loop.rs",
        "submit_results",
        &["hypothesis_loop::submit_results"],
    ),
    // untenanted: the method catalog (`methods`, `method_capabilities`), on
    // the caller's stamped transaction (backlog 30c84267).
    (
        "experiments.rs",
        "add_method",
        &[
            "MethodRepository::insert",
            "MethodRepository::link_capability",
        ],
    ),
    // untenanted: methods.
    (
        "experiments.rs",
        "design_experiment",
        &["MethodRepository::get"],
    ),
    // untenanted: the method catalog, on the caller's stamped read (backlog
    // 30c84267).
    (
        "experiments.rs",
        "find_methods",
        &[
            "MethodRepository::find_by_embedding",
            "MethodRepository::get_capabilities",
        ],
    ),
    (
        "experiments.rs",
        "method_gap_analysis",
        &["MethodRepository::get_methods_for_capability"],
    ),
    // untenanted: the latest cluster run (`ClusterRunRepository::latest`, the
    // lookup `/claims/:id/placement` shares); the members and the edges among
    // them are read through the viewer.
    ("graph.rs", "expand", &["ClusterRunRepository::latest"]),
    // untenanted: the latest cluster run, as `expand`; the clusters and the
    // edges between them are recomputed through the viewer (backlog 82d84fc9).
    // `begin` and the timeout read no table: they put the request's
    // `timeout_ms` on a transaction of the already stamped connection.
    (
        "graph.rs",
        "overview",
        &[
            "Acquire::begin",
            "ClusterRunRepository::latest",
            "epigraph_db::lower_local_statement_timeout",
        ],
    ),
    // untenanted: the latest cluster run (`ClusterRunRepository::latest`, shared
    // with `/claims/:id/placement` and `graph_neighborhood.rs::expand`); the
    // theme, its neighbourhoods and their edges are read through the viewer
    // (backlog 01e0b839).
    (
        "graph.rs",
        "themes_expand",
        &["ClusterRunRepository::latest"],
    ),
    // untenanted: the Atlas layout run and its epoch flag (migration 197); the
    // run's contents are read through the viewer (`overview`, `region_detail`,
    // `unplaced_themes`).
    (
        "graph_layout.rs",
        "themes_layout_as",
        &["AtlasLayoutRepository::run"],
    ),
    // untenanted: the run, and both drill-down ids resolved to theme ids in
    // one statement (`claim_themes`, `atlas_layout_themes`); each side is then
    // refused unless `any_visible_member` (viewed) finds a readable member.
    (
        "graph_layout.rs",
        "graph_links",
        &[
            "AtlasLayoutRepository::resolve_sides",
            "AtlasLayoutRepository::run",
        ],
    ),
    // untenanted: the latest cluster run (`ClusterRunRepository::latest`, shared
    // with `/claims/:id/placement`).
    (
        "graph_neighborhood.rs",
        "expand",
        &["ClusterRunRepository::latest"],
    ),
    // stamped: `groups`, `group_memberships` and `group_key_epochs` have row
    // security (077), and each route runs on ONE connection stamped with the
    // caller's viewer; the group-admin check is the database's, for the caller.
    // add_member and remove_member: the admin check first, then the group and the
    // roster write (add_member's locks and compares the epoch). add_member and
    // rotate_key ask the admin check again once the roster is locked.
    // create_group: the INSERT's `WITH CHECK` binds the creator to the stamped
    // principal. get_group: the caller's own
    // membership first (a non-member is refused before existence is told),
    // then the group, its roster and epoch under row security.
    (
        "groups.rs",
        "add_member",
        &[
            "GroupMembershipRepository::add_member_conn",
            "GroupRepository::get_by_id_conn",
            "group_authz::require_group_admin_conn",
            "group_authz::require_group_admin_conn",
        ],
    ),
    (
        "groups.rs",
        "create_group",
        &["GroupRepository::create_with_admin_conn"],
    ),
    (
        "groups.rs",
        "get_group",
        &[
            "GroupKeyEpochRepository::get_current_epoch_conn",
            "GroupMembershipRepository::get_members_conn",
            "GroupMembershipRepository::is_member_conn",
            "GroupRepository::get_by_id_conn",
        ],
    ),
    // get_group_authority (migration 431): one definer call on the caller's
    // write_as transaction; the definer's gate is the stamped principal (a
    // registered reader or a live admin of the group), and it audits the call.
    (
        "groups.rs",
        "get_group_authority",
        &["GroupMembershipRepository::team_authority_conn"],
    ),
    (
        "groups.rs",
        "remove_member",
        &[
            "GroupMembershipRepository::revoke_member_unless_last_admin_conn",
            "GroupRepository::get_by_id_conn",
            "group_authz::require_group_admin_conn",
        ],
    ),
    (
        "groups.rs",
        "rotate_key",
        &[
            "GroupKeyEpochRepository::rotate_conn",
            "group_authz::require_group_admin_conn",
            "group_authz::require_group_admin_conn",
        ],
    ),
    // the caller's own declaration (the owner group of the row it creates); the
    // shared loop, handed the viewer, does the rest on a transaction stamped
    // with it.
    (
        "hypothesis.rs",
        "create_hypothesis",
        &[
            "ClaimRepository::default_decl_for_author",
            "Viewer::resolve_conn",
            "db_pool.acquire",
        ],
    ),
    // untenanted: methods.
    ("methods.rs", "get_method", &["MethodRepository::get"]),
    // (`papers.rs::list_papers` left this list with backlog 34864fb5's review:
    // its `papers` reads bind the viewer's predicate as well as running on the
    // caller's stamped connection, in `PaperRepository::list_visible*`.)
    // stamped write (migration 246): the caller's home group (a definer
    // answer on the pool, as every claim-writing handler resolves it), then
    // the public paper row written and read back on the caller's stamped
    // transaction (`begin_claim_write`), whose row security decides.
    (
        "papers.rs",
        "create_paper",
        &[
            "ClaimRepository::default_decl_for_author_pool",
            "PaperRepository::get_or_create",
            "PaperRepository::registered_row",
        ],
    ),
    // stamped: `epigraph_paper_merged_into` (migration 406) names a survivor
    // only to a session that may read both rows, and the paper itself was read
    // through the viewer first.
    (
        "papers.rs",
        "get_paper",
        &["PaperRepository::resolve_merged_conn"],
    ),
    // write, on a transaction stamped with the caller's viewer, who owns the
    // perspective.
    (
        "perspective.rs",
        "create_perspective",
        &[
            "PerspectiveRepository::create",
            "belief::create_edge_under_savepoint",
        ],
    ),
    // gated (`PerspectiveRepository::get_by_id`) then write, on a transaction
    // stamped with the caller's viewer: `perspectives`' owner-scoped UPDATE
    // (migration 117) decides write authority, and the repo answers
    // `WriteRefused` for a row it will not update (backlog 0f2f9ddb).
    (
        "perspective.rs",
        "set_source_reliability",
        &["PerspectiveRepository::set_source_reliability_conn"],
    ),
    // write on a transaction stamped with the caller's viewer; the system
    // agent and its declaration are agents reads.
    (
        "policies.rs",
        "create_challenge",
        &[
            "ClaimRepository::default_decl_for_author_pool",
            "PolicyRepository::find_challenge_by_hash",
            "PolicyRepository::insert_challenge",
            "PolicyRepository::lock_challenge_create",
            "workflows::get_or_create_system_agent",
        ],
    ),
    // lifecycle (every privatization.rs entry).
    (
        "privatization.rs",
        "abort_plan",
        &[
            "Connection::begin",
            "lifecycle_served",
            "maintenance",
            "privatization::abort_plan_conn",
            "record_custodial_act",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "apply_plan",
        &[
            "PrivatizationRepository::apply_meets_plaintext_count_conn",
            "dispatch",
            "lifecycle_served",
            "maintenance",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "approve_plan",
        &[
            "Connection::begin",
            "PrivatizationRepository::record_plan_audit_conn",
            "PrivatizationRepository::transition_plan_conn",
            "lifecycle_served",
            "maintenance",
            "record_custodial_act",
            "require_plan_authority",
        ],
    ),
    // lifecycle: instance-admin authority over the target group is checked
    // before the maintenance reads; the previews are rendered through the
    // viewer.
    (
        "privatization.rs",
        "create_plan",
        &[
            "Connection::begin",
            "PrivatizationRepository::apply_meets_plaintext_count_conn",
            "PrivatizationRepository::create_previewed_plan",
            "PrivatizationRepository::plan_conflicts_conn",
            "PrivatizationRepository::public_items_of_other_groups_conn",
            "PrivatizationRepository::select",
            "authors_losing_own_claims",
            "boundary_edge_counts",
            "freeze_into",
            "instance_authz::require_instance_admin_for_group",
            "lifecycle_served",
            "omitted_edge_types",
            "record_custodial_act",
            "resolve_seeds",
        ],
    ),
    // lifecycle: the audit read is stamped; the maintenance write logs it.
    (
        "privatization.rs",
        "get_audit",
        &[
            "PrivatizationRepository::load_audit_conn",
            "SecurityEventRepository::log_conn",
            "lifecycle_served",
            "maintenance",
        ],
    ),
    (
        "privatization.rs",
        "get_plan",
        &[
            "PrivatizationRepository::item_state_counts_conn",
            "PrivatizationRepository::skipped_item_counts_conn",
            "lifecycle_served",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "get_plan_items",
        &[
            "PrivatizationRepository::load_plan_conn",
            "PrivatizationRepository::load_plan_items_conn",
            "lifecycle_served",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "list_plans",
        &[
            "PrivatizationRepository::list_plans_conn",
            "lifecycle_served",
        ],
    ),
    // lifecycle: called by `apply_plan` after its authority check. The verdict is
    // read on the maintenance connection; the refusal lists only the conflicting
    // claims the actor's own viewer reads, and counts the rest.
    (
        "privatization.rs",
        "refuse_unresolved_conflicts",
        &["maintenance"],
    ),
    (
        "privatization.rs",
        "revert_plan",
        &[
            "PrivatizationRepository::revert_meets_plaintext_count_conn",
            "PrivatizationRepository::sealed_item_count_conn",
            "dispatch",
            "lifecycle_served",
            "maintenance",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "seal_commit",
        &[
            "Connection::begin",
            "PrivatizationRepository::all_sealed_at_conn",
            "PrivatizationRepository::begin_batch_conn",
            "PrivatizationRepository::epoch_is_active_for_share_conn",
            "PrivatizationRepository::lock_claims_for_seal_conn",
            "PrivatizationRepository::plan_contains_conn",
            "PrivatizationRepository::previously_sealed_conn",
            "PrivatizationRepository::record_seal_audit_conn",
            "PrivatizationRepository::seal_claims_conn",
            "PrivatizationRepository::seal_commit_rows_conn",
            "enqueue_reseal_check",
            "lifecycle_served",
            "maintenance",
            "refuse_if_sealed_for_another_group",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "seal_manifest",
        &[
            "PrivatizationRepository::active_epoch_conn",
            "PrivatizationRepository::left_open_by_reseal_conn",
            "PrivatizationRepository::previously_sealed_conn",
            "PrivatizationRepository::seal_manifest_page_conn",
            "lifecycle_served",
            "log_manifest_read",
            "maintenance",
            "require_plan_authority",
        ],
    ),
    (
        "privatization.rs",
        "unseal_commit",
        &[
            "Connection::begin",
            "PrivatizationRepository::active_epoch_conn",
            "PrivatizationRepository::begin_batch_conn",
            // Only the kind of the evidence rows the full-cover check has just matched
            // to this plan's locked claims; it returns ids the handler already holds.
            "PrivatizationRepository::embedded_evidence_conn",
            "PrivatizationRepository::enqueue_job_conn",
            "PrivatizationRepository::lock_claims_for_seal_conn",
            "PrivatizationRepository::plan_contains_conn",
            "PrivatizationRepository::record_seal_audit_conn",
            // The claims this transaction has just restored, read back in it for the
            // size of their seal; an answer names only ids the request holds.
            "PrivatizationRepository::seal_commit_rows_conn",
            "PrivatizationRepository::unseal_claims_conn",
            "PrivatizationRepository::unseal_commit_rows_conn",
            "enqueue_reseal_check",
            "lifecycle_served",
            "maintenance",
            "refuse_if_sealed_for_another_group",
            "require_plan_authority",
            "reseal_refusal",
        ],
    ),
    (
        "privatization.rs",
        "unseal_manifest",
        &[
            "PrivatizationRepository::active_epoch_conn",
            "PrivatizationRepository::key_check_row_conn",
            "PrivatizationRepository::left_open_by_reseal_conn",
            "PrivatizationRepository::reseal_check_due_conn",
            "PrivatizationRepository::unseal_manifest_page_conn",
            "enqueue_reseal_check",
            "lifecycle_served",
            "log_manifest_read",
            "maintenance",
            "require_plan_authority",
            "reseal_refusal",
        ],
    ),
    // write on a transaction stamped with the caller's viewer: the claim is
    // read through the viewer; the rest is identity data every session reads
    // (the agent a name or ORCID derives, the system-agent registry), the
    // control check `GroupMembershipRepository::owner_group_control_conn`
    // (does the viewer's principal live-write the claim's owning group, asked
    // on this stamped transaction; ownership P1) and the credit check
    // `AgentRepository::speaks_for` (is the caller each author and the
    // ingestion agent, or its human through a live binding), then the four
    // edge writes and the organization agent, which the edge trigger and WITH
    // CHECK decide.
    (
        "provenance.rs",
        "set_provenance",
        &[
            "AgentRepository::get_by_public_key",
            "AgentRepository::speaks_for",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            "GroupMembershipRepository::owner_group_control_conn",
            "SystemAgentRepository::registered_agent_ids",
            "find_or_create_org_agent",
        ],
    ),
    // no SQL: the query embedding.
    ("rag.rs", "rag_context", &["generate_query_embedding"]),
    ("rag.rs", "search_evidence", &["generate_query_embedding"]),
    // no SQL: the query embedding (the claims-space provider, no database
    // read); the recall core it feeds takes the viewer (backlog 6c79d2df).
    ("mcp_twins.rs", "recall", &["recall_query_embedding"]),
    (
        "mcp_twins.rs",
        "recall_with_context",
        &["recall_with_context_query_embedding"],
    ),
    // no SQL: `from_state` only gathers the pools and the signing key the
    // write core runs on (backlog fff61b9e). The core then takes the viewer,
    // and its writes run on a transaction stamped with the token's agent.
    (
        "mcp_write_twins.rs",
        "ingest_document_inline",
        &["McpWriteHost::from_state"],
    ),
    (
        "mcp_write_twins.rs",
        "ingest_document_spine",
        &["McpWriteHost::from_state"],
    ),
    // write: migration 498's SECURITY DEFINER on a transaction stamped from
    // this viewer. It takes the revoker from the stamp, re-checks the grant on
    // the token's client record and applies the read rule to both claim ids.
    (
        "revoke_signature.rs",
        "revoke_claim_signature",
        &["ClaimSignatureRevocationRepository::revoke_conn"],
    ),
    // gated (the parent run and the group that will own the run are read from
    // the viewer, a hypothesis through `require_hypothesis`) then write: the
    // run, its ledger row and its `tests_hypothesis` edge, on ONE transaction
    // stamped with this viewer (backlog 4e639884).
    (
        "runs.rs",
        "create_run",
        &[
            "EdgeRepository::create_signed_conn",
            "RunRepository::create_conn",
            "check_agents",
            "recording",
        ],
    ),
    // gated (`RunRepository::get` through the viewer, its group writable) then
    // write: that run's next revision and its ledger row, on the caller's
    // stamped transaction. In both, `check_agents` asks which of the caller's
    // own ids name no agent, and `recording` runs no SQL.
    (
        "runs.rs",
        "revise_run",
        &["RunRepository::revise_conn", "check_agents", "recording"],
    ),
    // The Rulings Docket write path (backlog f717ae8c) left this directory
    // for `epigraph-service`'s `rulings_docket::record` (backlog 3ed8be55),
    // whose doc carries the reasons its gate's and write's unviewed calls had
    // here (the caller's own write authority, the tenancy reads on the write
    // transaction, the stamped writes); the handlers pass the viewer to it.
    // no SQL (embeddings, including `generate_walk_query_embedding`, the
    // pageable request's variant that answers 503 instead of the mock when the
    // service fails). The centroid-dimension probe's `sqlx::query_scalar` left
    // with the 3072 auto-detect (backlog c54590e7). The diverse arm's content
    // read left this list when it became
    // `ClaimRepository::semantic_selected_claims(.., &viewer, ..)` (backlog
    // 67c905a3), and its theme shortlist when it became
    // `ClaimThemeRepository::find_similar_visible_themes_at_dim(.., &viewer,
    // ..)` (backlog 408e1f7a).
    (
        "search.rs",
        "semantic_search",
        &[
            "generate_query_embedding",
            "generate_query_embedding",
            "generate_walk_query_embedding",
        ],
    ),
    // agents are untenanted: the binding read is migration 149's SECURITY
    // DEFINER `epigraph_human_of`, which answers on authority (a live binding),
    // not on what the viewer may read. Run on the caller's stamped connection
    // (backlog 1dea9589).
    (
        "events.rs",
        "attributed_agent",
        &["AgentRepository::speaks_for"],
    ),
    // version counter: one number over the whole event log, no row and no
    // payload. It runs on the caller's stamped connection and calls migration
    // 538's SECURITY DEFINER version function: a maximum over the rows
    // the caller reads would move the snapshot's default version per caller.
    // The rows themselves come from `list_query`, which takes the viewer.
    (
        "events.rs",
        "graph_snapshot",
        &["EventRepository::get_latest_version"],
    ),
    // stamped: timeline.rs reads on the caller's stamped connection, and only
    // for the agent itself or a session the administrator probe admits
    // (backlog 02b9337d). `security_events` row security filters its half;
    // `activities` has none, so the handler's own check is its limit.
    (
        "timeline.rs",
        "get_agent_timeline",
        &[
            "ActivityRepository::list_by_agent",
            "SecurityEventRepository::query",
            "SecurityEventRepository::session_reads_every_principal",
        ],
    ),
    // no SQL: `validate_packet` runs no tenancy read. `propagate_from` left
    // this list with the in-memory orchestrator registration it ran on
    // (backlog 7b3722b5).
    // The two post-commit embedding UPDATEs (claim, figure evidence) now
    // receive the viewer (`AppState::store_claim_embedding_as` /
    // `store_evidence_embedding_as`, backlog 1e2315a9), so they left this list.
    ("submit.rs", "submit_packet", &["validate_packet"]),
    // write / read: team_groups.rs (migration 263). Each handler spends its
    // viewer on `write_as` (`read_as` for the list) and calls one 263 definer
    // on that stamped transaction through `PersonTeamGroupRepository`; the
    // definer reads the caller from the stamp and decides who may (a Person
    // signed in as themselves, a live admin, the invitee), so no call here
    // takes the viewer as an argument.
    (
        "team_groups.rs",
        "accept_invitation",
        &["PersonTeamGroupRepository::accept_conn"],
    ),
    (
        "team_groups.rs",
        "create_team_group",
        &["PersonTeamGroupRepository::create_conn"],
    ),
    (
        "team_groups.rs",
        "decline_invitation",
        &["PersonTeamGroupRepository::decline_conn"],
    ),
    (
        "team_groups.rs",
        "invite_to_group",
        &["PersonTeamGroupRepository::invite_conn"],
    ),
    (
        "team_groups.rs",
        "my_groups",
        &[
            "PersonTeamGroupRepository::my_groups_conn",
            "PersonTeamGroupRepository::my_invitations_conn",
        ],
    ),
    // gated (`write_target_of`) then write. Its provenance row
    // (`record_mark_duplicate`) is on the act's own caller-stamped
    // transaction: migration 421 gives the row the claim's pair.
    (
        "versioning.rs",
        "mark_duplicate",
        &[
            "ClaimRepository::mark_duplicate_act_attributed_conn",
            "admin_session_or_deferral",
            "record_mark_duplicate",
        ],
    ),
    // gated (`write_target_of`, both claims) then write: the retraction act
    // runs on the caller-stamped transaction, whose row security decides
    // write authority (as `supersede_act_conn` below); the cascade deferral
    // (migration 398's `retraction` cause) is recorded on the same transaction
    // by 117's definer, which checks the act itself (CX03).
    (
        "versioning.rs",
        "retract_claim",
        &[
            "ClaimRepository::retract_act_conn",
            "admin_session_or_deferral",
        ],
    ),
    // gated (`write_target_of`) then write. The detached factors SELECT that
    // was registered here only logged a count and is deleted (backlog 79e1f75d).
    // The `claim.superseded` event is one `events` insert on the act's
    // transaction (backlog 8fcc36a0).
    (
        "versioning.rs",
        "supersede_claim",
        &[
            "ClaimRepository::supersede_act_conn",
            "EventRepository::publish_or_log_conn",
            "supersede_session_or_deferral",
        ],
    ),
    (
        "versioning.rs",
        "unmark_duplicate",
        &["ClaimRepository::session_may_unmark_conn"],
    ),
    // gated (`get_by_id_with_labels`) then write. `retired_at_of` reads the
    // hierarchical row back on the same caller-stamped transaction when the
    // `retire_if_live` mirror changed 0 rows (migration 237's owner-scoped
    // UPDATE policy filters a non-writer's write silently), so a filtered
    // write refuses the request instead of committing the claim's half alone;
    // `workflows` row security (183) bounds that read like the write.
    // `caller_admins` is the retirement's ADMIN check (ownership P1) on the
    // same stamped transaction: it reads the caller's own live membership of
    // a group (`owner_group_control_conn`), which is the caller's to know and
    // is no read of another row. It runs for each claim's owner group (from
    // the viewed `tenancy_of_conn` read) and for the owner group of the live
    // hierarchical row sharing the id, which `tenancy_of` and `retired_at_of`
    // read on that same transaction: deliberately the reach `retire_if_live`
    // has, not the viewer's, so the gate covers exactly the row the mirror
    // would retire (on a privileged session, one the viewer could not read
    // too); the refusal names only the id the caller already gave.
    (
        "workflows.rs",
        "deprecate_workflow",
        &[
            "ClaimRepository::deprecate_claim",
            "EventRepository::publish_or_log_conn",
            "WorkflowRepository::retire_if_live",
            "WorkflowRepository::retired_at_of",
            "WorkflowRepository::retired_at_of",
            "WorkflowRepository::tenancy_of",
            "caller_admins",
            "caller_admins",
        ],
    ),
    // the existence check is the caller's viewed read (backlog 08061583);
    // the insert stays on the pool because `behavioral_executions` has no row
    // security (the workflow was already read through the caller's view).
    (
        "workflows.rs",
        "record_behavioral_execution",
        &["BehavioralExecutionRepository::create"],
    ),
    // write on a transaction stamped with the caller's viewer, after the
    // database's lineage-authority check for the caller. The lineage lock
    // (backlog bf2e9aa6) locks the parent's row and takes an advisory lock on
    // the same stamped transaction; it returns nothing to the caller. Nor do
    // the plan locks of the workflows the authority passes returned.
    // stamped: `WorkflowRepository::embed_opt_out_any`, one boolean about the
    // workflows the locked authority pass returned (migration 382), under the
    // `workflows` table's row security on that transaction; a row it cannot
    // read answers "opted out".
    (
        "workflows.rs",
        "evolve_step",
        &[
            "ClaimRepository::evolve_step_conn",
            "ClaimRepository::lock_claim_any_visibility",
            "WorkflowRepository::embed_opt_out_any",
            "WorkflowRepository::lock_plans_for_evolve",
            "WorkflowRepository::lock_plans_for_evolve",
            "WorkflowRepository::lock_step_lineage_for_evolve",
            "record_api_lineage_writes",
            "versioning::admin_session_or_deferral",
        ],
    ),
    // stamped: both searches run on the caller's viewer-stamped connection,
    // and since migration 183 (ruling R-74) row security on `workflows` admits
    // only public rows and rows of the caller's read set.
    (
        "workflows.rs",
        "find_workflow_hierarchical",
        &[
            "WorkflowRepository::find_hierarchical_by_embedding",
            "WorkflowRepository::search_hierarchical_by_text",
        ],
    ),
    // authority: `epigraph_ingest_executor::lineage_name_taken_conn`, on a
    // transaction stamped from the handler's viewer (`begin_caller_workflow_tx`,
    // viewed) and rolled back: whether the ingest's canonical_name already
    // names a lineage (a stamped head lookup and the hidden-rows boolean), so
    // an ingest that cannot match sends no goal text to the embedder (backlog
    // 1e56802f). One boolean, reported to nobody; the match itself
    // (`matching_workflow_conn`) is handed the viewer.
    (
        "workflows.rs",
        "ingest_goal_match",
        &["epigraph_ingest_executor::lineage_name_taken_conn"],
    ),
    // write: the ingest runs AS THE CALLER, on a transaction stamped from the
    // handler's viewer (`begin_caller_workflow_tx`, viewed), as do the
    // post-commit embeds; the authorship edges name that principal.
    // write: `record_api_embed_opt_out` sets the row's `embed_opt_out` on that
    // transaction (migration 382) and returns the row's one flag.
    (
        "workflows.rs",
        "ingest_workflow",
        &["record_api_authorship", "record_api_embed_opt_out"],
    ),
    // The `workflows` row lock, the plan check and the counter UPDATE are
    // one viewed call, `WorkflowRepository::record_hierarchical_outcome`
    // (backlog c34a0643; it used to be two inline statements here).
    // write: `BehavioralExecutionRepository::create_reported`, the step rows on
    // the stamped transaction, their pair stamped by the database from the
    // workflow or (a reporter without authority) the session's own write
    // group (migration 363). session: `WorkflowRepository::reporter_write_group`
    // reads `epigraph_writer_group()`, the session's own default write group,
    // no tenant row. no SQL: `outcome_companion_draft`, the opt-in outcome
    // companion's text and its embedding, before the transaction opens
    // (backlog c276b834; its write is `write_outcome_companion_in`, viewed).
    (
        "workflows.rs",
        "report_hierarchical_outcome",
        &[
            "BehavioralExecutionRepository::create_reported",
            "WorkflowRepository::reporter_write_group",
            "outcome_companion_draft",
        ],
    ),
    // audit: the admin arm's `workflows.admin_write` row for a report that
    // counts toward promotion (migration 112's definer, on the report's own
    // transaction); the authority read itself is `workflow_authority`,
    // handed the viewer.
    (
        "workflows.rs",
        "api_reporter_standing",
        &["audit_api_admin_workflow_write"],
    ),
    // gated (`get_by_id_with_labels`) then write on the stamped transaction.
    // The counter read on that transaction left this list when it became
    // `WorkflowRepository::flat_workflow_claim(.., &viewer, ..)` (backlog
    // 67c905a3). no SQL: `outcome_companion_draft`, as in
    // `report_hierarchical_outcome`.
    (
        "workflows.rs",
        "report_outcome",
        &[
            "BehavioralExecutionRepository::create",
            "ClaimRepository::set_properties_conn",
            "ClaimRepository::update_truth_value_conn",
            "outcome_companion_draft",
        ],
    ),
    // untenanted: behavioral_executions.
    (
        "workflows.rs",
        "search_workflows",
        &[
            "BehavioralExecutionRepository::rolling_success_rate",
            "BehavioralExecutionRepository::rolling_success_rate",
        ],
    ),
    // write: as ingest_workflow (the caller's own stamp, viewed; authorship
    // edges, `record_api_embed_opt_out`'s read of the row's flag), plus the
    // `workflow.created` event.
    (
        "workflows.rs",
        "store_workflow",
        &[
            "EventRepository::publish_or_log_conn",
            "record_api_authorship",
            "record_api_embed_opt_out",
        ],
    ),
    // ── route helpers a handler hands its viewer to ──────────────────────
    //
    // A handler that passes `&viewer` to one of these counts that call as
    // viewed, so each helper's own body is measured and reviewed here.
    //
    // claims.rs::create_claim_core (POST /claims). untenanted:
    // the CALLER's own LIVE role in the group it asks to encrypt into
    // (the authenticated id, never the body; asked on a `read_as` connection
    // stamped from this viewer, backlog f712db53), then that group's current key epoch,
    // read only after the membership check passed; the author's agent row.
    // write: everything else runs on the claim-write transaction stamped with
    // this viewer, the provenance row included (`WriteRecord`, backlog
    // 49efaec1); the AUTHORED / HAS_TRACE / DERIVED_FROM edges follow on
    // transactions of their own with the same stamp. The
    // best-effort post-commit embedding now receives the viewer
    // (`AppState::store_claim_embedding_as`, backlog 1e2315a9), so one
    // `sqlx::query(UPDATE).execute` left this list.
    // Claim visibility controls (docs/tenancy/claim-visibility-controls.md):
    // `resolve_write_decl` (on a `db_pool.acquire`) runs only definers (107's
    // author decl, migration 206's team list) for the AUTHOR, before the
    // transaction; `Viewer::resolve` re-resolves the CALLER's own viewer once
    // when that resolution minted its home group mid-request;
    // `write_tenancy_report` reads back the row this call wrote or found on a
    // `begin_claim_write` transaction stamped with this viewer (it takes the
    // connection, not the viewer), and falls back to the declaration only when
    // that read fails. The structural edges run at ONE loop
    // site, `create_signed_conn` on a `begin_claim_write` transaction stamped
    // with this viewer (backlog 97ae5b9c). Backlog 900c2cb0
    // retired the `fully_private` create tier, and with it the sealed
    // submit's membership read, its epoch read and its `claim_encryption`
    // insert.
    (
        "claims.rs",
        "create_claim_core",
        &[
            "AgentRepository::get_by_id",
            "CandidateStateRepository::arm_candidate_writes",
            "CandidateStateRepository::disarm_candidate_writes",
            "ClaimRepository::create_strict_signed",
            "ClaimRepository::lock_claim_create",
            "ClaimRepository::resolve_write_decl",
            "ClaimRepository::write_tenancy_report",
            "EdgeRepository::create_signed_conn",
            "Viewer::resolve",
            "WriteRecord::claim_created",
            "db_pool.acquire",
            "sqlx::query(UPDATE).execute",
            "sqlx::query(UPDATE).execute",
        ],
    ),
    // stamped: computation.rs::apply_bp_updates runs on a write transaction
    // stamped with this viewer; its "which ids are visible" read and the role
    // read are row security's (a single layer, as every stamped entry), and
    // the writes are WITH CHECK's. BP apply is off unless the operator turns
    // it on (EPIGRAPH_BP_APPLY).
    (
        "computation.rs",
        "apply_bp_updates",
        &[
            "sqlx::query(UPDATE).execute",
            "sqlx::query(UPDATE).execute",
            "sqlx::query_scalar(SELECT).fetch_all",
            "sqlx::query_scalar(dynamic).fetch_all",
        ],
    ),
    // stamped: edges.rs's DS recomputation after an edge write runs on a
    // transaction stamped with this viewer (backlog 8d720490 (5)). The one
    // unviewed read left, the reasoning traces that name the updated claim,
    // is row security's and reaches no response field; the recompute it feeds
    // takes the viewer. The source-author read splices the viewer.
    (
        "edges.rs",
        "propagate_to_dependents",
        &["sqlx::query_as(SELECT).fetch_all"],
    ),
    // stamped by both callers: every projection splices the viewer except
    // `agents` (untenanted), whose names it reads through migration 309's
    // disclosure on the caller's connection (`AgentDisclosureRepository::names`,
    // a definer that applies its own audience: the session stamp; an unstamped
    // call is the outsider).
    (
        "graph_query_utils.rs",
        "load_subgraph_conn",
        &["AgentDisclosureRepository::names"],
    ),
    // stamped: the plan read on the actor's own stamped connection; the 404 is
    // migration 087's SELECT policy.
    (
        "privatization.rs",
        "load_plan_for_actor",
        &["PrivatizationRepository::load_plan_conn"],
    ),
    // no SQL: the savepoint around the viewer-taking theme probe.
    (
        "search.rs",
        "probe_theme_coverage_isolated",
        &[
            "sqlx::query(RELEASE).execute",
            "sqlx::query(SAVEPOINT).execute",
        ],
    ),
    // write: submit.rs::persist_packet runs on the claim-write transaction
    // stamped with this viewer (claim, trace, evidence, edges); the raw-pool
    // read is the packet's author agent (untenanted). `resolve_write_decl`,
    // `Viewer::resolve` and `write_tenancy_report` are `create_claim_core`'s
    // (above), for the packet's `visibility`; one `db_pool.acquire` is the
    // resolution's. The other, and `author_naming`, refuse a body-named author
    // the caller may not name BEFORE that resolution (backlog 1c5edc26): a
    // read of binding facts through app-callable definers (122/149), asked
    // about the caller and the author, never about any group.
    // `visible_claim_ids` DOES take a viewer, under the name `caller`: the
    // request's own, not the one a team grant widened for the write (backlog
    // 78cc4f88), which is why it does not read as `viewer` here.
    (
        "submit.rs",
        "persist_packet",
        &[
            "AgentRepository::author_naming",
            "AgentRepository::get_by_id",
            "ClaimRepository::resolve_write_decl",
            "ClaimRepository::visible_claim_ids",
            "ClaimRepository::write_tenancy_report",
            "Viewer::resolve",
            "db_pool.acquire",
            "db_pool.acquire",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            "EdgeRepository::create_signed_conn",
            // The evidence's `supports` edge (backlog 2d60f619), on the same
            // stamped claim-write transaction.
            "EvidenceRepository::link_to_claims_signed_conn",
            "sqlx::query(?).execute",
            "sqlx::query(?).execute",
            "sqlx::query(?).execute",
            "sqlx::query(UPDATE).execute",
            "sqlx::query(UPDATE).execute",
            // The idempotency key's lock, the record found under it, and the
            // response stored before COMMIT with the record re-read on a
            // conflict (migration 380, backlog 7849aac6): on the same stamped
            // claim-write transaction, whose row security admits only the
            // caller's own records (`principal_id = epigraph_principal_id()`),
            // keyed on the viewer's own principal.
            "SubmitIdempotencyRepository::find",
            "SubmitIdempotencyRepository::find",
            "SubmitIdempotencyRepository::lock",
            "SubmitIdempotencyRepository::record",
            // The created claim's provenance row (backlog 49efaec1), on the same
            // stamped claim-write transaction.
            "WriteRecord::claim_created",
        ],
    ),
    // stamped: submit.rs::stored_submission reads the caller's own
    // idempotency record (migration 380, backlog 7849aac6) on a claim-write
    // transaction stamped with this viewer, and rolls it back; 380's row
    // security admits only rows whose `principal_id` is the session
    // principal, and the key it asks for is the viewer's own principal's.
    (
        "submit.rs",
        "stored_submission",
        &["SubmitIdempotencyRepository::find"],
    ),
    // write: workflows.rs's ingest helpers run on the caller-stamped
    // transaction; the lineage anchors are workflows rows, read under row
    // security on that stamped transaction (migration 183, ruling R-74), the
    // authority check is for the caller's principal over each anchor, and the
    // rest record the submitter, the per-anchor provenance and the admin audit.
    // The post-commit goal embedding updates the row the caller just wrote,
    // on a transaction stamped from its viewer (row security decides).
    (
        "workflows.rs",
        "store_workflow_goal_embedding",
        &["WorkflowRepository::set_goal_embedding"],
    ),
    (
        "workflows.rs",
        "record_workflow_submitter",
        &[
            "WorkflowRepository::record_submitter",
            "audit_api_admin_workflow_write",
            "record_api_caller_workflow_write",
        ],
    ),
    (
        "workflows.rs",
        "workflow_ingest_submitter",
        &["WorkflowRepository::ingest_anchors"],
    ),
    // backlog c276b834: the outcome companion, on the report's own
    // transaction, stamped from the caller. untenanted:
    // `AgentRepository::get_by_id` reads the caller's own `agents` row for its
    // key when the server has no edge signer. The companion's default
    // resolution, its writes and its `cites` probe are in
    // `wo::write_outcome_companion`, handed the viewer.
    (
        "workflows.rs",
        "write_outcome_companion_in",
        &["AgentRepository::get_by_id"],
    ),
    // no row: the advisory lock of the caller's own companion, whose author is
    // the viewer's principal.
    (
        "workflows.rs",
        "lock_outcome_companion_in",
        &["workflow_outcome::lock_outcome_companion"],
    ),
    // backlog c831df4a: the step routes and the lineage gate hand the caller's
    // viewer to `workflow_authority`, which reads the target row through it
    // (`WorkflowRepository::tenancy_as_viewer`, viewed) before any answer names
    // the row. Unviewed, by design:
    // * the executor's step write on the caller-stamped transaction
    //   (`begin_caller_workflow_tx`, viewed; row security decides the rows,
    //   the caller's authority over the workflow is the gate), the AUTHORED
    //   edges and the per-write provenance / admin audit rows;
    // * the head / lineage resolution, which must see every workflow the
    //   write would touch so each is authority-checked (an unreadable one is
    //   then refused by the viewed read);
    // * the gate's own arms, which run only on a row the caller reads: the
    //   recorded submitter, the submitter's operator, the caller's own acting
    //   operator link (the delegate arm, operator ruling R-183: migration
    //   107's caller-side definer, keyed on the caller, not on a row), the
    //   caller's live membership of the row's owner group
    //   (`api_owner_group_arm`, given the viewed read's owner group; asked of
    //   the live-membership definer and the caller-stamped session, not of a
    //   viewer) and the admin grant.
    // stamped: `WorkflowRepository::embed_opt_out_any`, one boolean about the
    // workflow the step was just written to and every workflow executing the
    // step claim's lineage (migration 382), under the `workflows` table's row
    // security on the caller's transaction; a row it cannot read answers
    // "opted out". definer: `WorkflowRepository::step_lineage_executors`
    // (migration 219), that set's workflow ids, unfiltered, kept server-side:
    // they reach the caller only as that one boolean.
    (
        "workflows.rs",
        "add_step",
        &[
            "WorkflowRepository::embed_opt_out_any",
            "WorkflowRepository::step_lineage_executors",
            "audit_api_admin_workflow_write",
            "epigraph_ingest_executor::add_step_as",
            "record_api_authorship",
            "record_api_caller_workflow_write",
        ],
    ),
    (
        "workflows.rs",
        "delete_step",
        &[
            "epigraph_ingest_executor::delete_step",
            "record_api_caller_workflow_write",
        ],
    ),
    // authority: whether the token's own client record still grants
    // `claims:admin` to the viewer's principal, one boolean the plan definers
    // check again on the write. untenanted: `oauth_clients`. The ingest itself
    // is handed the viewer.
    (
        "workflows.rs",
        "execute_admitted_ingest",
        &["live_admin_grant"],
    ),
    (
        "workflows.rs",
        "require_api_lineage_authority",
        // Both are AUTHORITY reads of the workflows executing a step's
        // lineage (the set the caller must hold authority over), so a viewer
        // predicate could only drop workflows and make the gate fail open.
        // `step_lineage_executors` (migration 219's definer) is the same set
        // read unfiltered; its ids stay in the server, and every refusal over
        // one the caller's own read did not return is the missing-parent
        // answer.
        &[
            "WorkflowRepository::step_lineage_executors",
            "WorkflowRepository::workflows_executing_step_lineage",
        ],
    ),
    (
        "workflows.rs",
        "require_api_workflow_authority",
        &["WorkflowRepository::head_by_canonical"],
    ),
    (
        "workflows.rs",
        "workflow_authority",
        &[
            "WorkflowRepository::submitter_of",
            "api_admin_arm",
            "api_owner_group_arm",
        ],
    ),
];

// ── source views ────────────────────────────────────────────────────────────

/// Two views of `src`, byte-for-byte the same length as it, so offsets agree:
///
/// * `code`: comments and string/char-literal CONTENTS replaced by spaces (the
///   quotes stay). Everything structural is read here, so a viewer named in a
///   comment or in a string does not count as a spend.
/// * `sql`: comments replaced by spaces, string contents kept. Read only for
///   the first word of a statement and for `#[cfg(..)]` predicates.
fn views(src: &str) -> (String, String) {
    let s = src.as_bytes();
    let n = s.len();
    let mut code = s.to_vec();
    let mut sql = s.to_vec();
    let blank = |code: &mut Vec<u8>, sql: &mut Vec<u8>, a: usize, b: usize, both: bool| {
        for k in a..b.min(n) {
            if s[k] != b'\n' {
                code[k] = b' ';
                if both {
                    sql[k] = b' ';
                }
            }
        }
    };
    let mut i = 0;
    while i < n {
        if s[i..].starts_with(b"//") {
            let j = s[i..].iter().position(|&c| c == b'\n').map_or(n, |p| i + p);
            blank(&mut code, &mut sql, i, j, true);
            i = j;
            continue;
        }
        if s[i..].starts_with(b"/*") {
            let (mut depth, mut j) = (0usize, i);
            while j < n {
                if s[j..].starts_with(b"/*") {
                    depth += 1;
                    j += 2;
                } else if s[j..].starts_with(b"*/") {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            blank(&mut code, &mut sql, i, j, true);
            i = j;
            continue;
        }
        let prev_is_ident = i > 0 && is_ident(s[i - 1]);
        if !prev_is_ident && (s[i] == b'r' || s[i] == b'b') {
            let mut j = i;
            if s[j] == b'b' {
                j += 1;
            }
            if j < n && s[j] == b'r' {
                let mut k = j + 1;
                while k < n && s[k] == b'#' {
                    k += 1;
                }
                if k < n && s[k] == b'"' {
                    let hashes = k - (j + 1);
                    let mut end = vec![b'"'];
                    end.extend(std::iter::repeat_n(b'#', hashes));
                    let close = find(s, &end, k + 1).unwrap_or(n);
                    blank(&mut code, &mut sql, k + 1, close, false);
                    i = close + end.len();
                    continue;
                }
            }
            if s[i] == b'b' && i + 1 < n && s[i + 1] == b'"' {
                i += 1;
            }
        }
        if s[i] == b'"' {
            let mut j = i + 1;
            while j < n && s[j] != b'"' {
                if s[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            blank(&mut code, &mut sql, i + 1, j, false);
            i = j + 1;
            continue;
        }
        if s[i] == b'\'' {
            // A char literal ('x', '\n', '\u{..}'); otherwise a lifetime.
            if i + 2 < n && s[i + 1] == b'\\' {
                let j = s[i + 2..]
                    .iter()
                    .position(|&c| c == b'\'')
                    .map_or(n, |p| i + 2 + p);
                blank(&mut code, &mut sql, i + 1, j, false);
                i = j + 1;
                continue;
            }
            if i + 2 < n && s[i + 2] == b'\'' {
                blank(&mut code, &mut sql, i + 1, i + 2, false);
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    (
        String::from_utf8(code).expect("only ASCII spaces were written"),
        String::from_utf8(sql).expect("only ASCII spaces were written"),
    )
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// Offsets in `[a, b)` where `word` occurs with no identifier byte on either side.
fn words(code: &str, word: &str, a: usize, b: usize) -> Vec<usize> {
    let s = code.as_bytes();
    let mut out = Vec::new();
    let mut from = a;
    while let Some(p) = find(s, word.as_bytes(), from) {
        if p >= b {
            break;
        }
        let end = p + word.len();
        if (p == 0 || !is_ident(s[p - 1])) && (end >= s.len() || !is_ident(s[end])) {
            out.push(p);
        }
        from = p + 1;
    }
    out
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn ident_at(s: &[u8], i: usize) -> &str {
    let mut j = i;
    while j < s.len() && is_ident(s[j]) {
        j += 1;
    }
    std::str::from_utf8(&s[i..j]).expect("ASCII identifier")
}

/// The offset of the bracket closing the one at `open`.
fn close_of(s: &[u8], open: usize) -> usize {
    let (o, c) = match s[open] {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        b'<' => (b'<', b'>'),
        other => panic!("close_of on {:?}", other as char),
    };
    let mut depth = 0usize;
    for (j, &ch) in s.iter().enumerate().skip(open) {
        if ch == o {
            depth += 1;
        } else if ch == c {
            depth -= 1;
            if depth == 0 {
                return j;
            }
        }
    }
    s.len() - 1
}

/// Spans of items under `#[cfg(test)]`, `#[cfg(all(test, ..))]` or
/// `#[cfg(not(feature = "db"))]`: test modules and the stub arm a handler has
/// when the database is compiled out. Neither serves a request.
fn excluded_spans(code: &str, sql: &str) -> Vec<(usize, usize)> {
    let (c, q) = (code.as_bytes(), sql.as_bytes());
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = find(c, b"#[cfg(", from) {
        from = at + 1;
        let open = at + 5;
        let close = close_of(c, open);
        let pred: String = std::str::from_utf8(&q[open + 1..close])
            .expect("utf-8")
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        if pred == "test" || pred.starts_with("all(test") || pred == "not(feature=\"db\")" {
            let brace = find(c, b"{", close).unwrap_or(c.len() - 1);
            let semi = find(c, b";", close).unwrap_or(c.len() - 1);
            let end = if semi < brace {
                semi
            } else {
                close_of(c, brace)
            };
            out.push((at, end));
        }
    }
    out
}

// ── handlers and their calls ────────────────────────────────────────────────

struct Handler {
    name: String,
    viewer: String,
    body: (usize, usize),
    /// Parameters typed as a pool (`&PgPool`): aliases of `state.db_pool`.
    pools: Vec<String>,
    /// Parameters typed as a connection (`&mut PgConnection`, `ScopedRead`,
    /// `ScopedTx`, `Transaction`): any use inside a call is a database call.
    conns: Vec<String>,
}

/// `(name, flattened type)` of each `<ident>: <type>` parameter in `params`
/// (the text between, and including, the parentheses). Pattern parameters
/// (`State(state): ..`) have no plain name and are skipped.
fn typed_params(params: &str) -> Vec<(String, String)> {
    let p = params.as_bytes();
    let inner = &p[1..p.len() - 1];
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    for (i, &c) in inner.iter().enumerate() {
        match c {
            b'>' if i > 0 && inner[i - 1] == b'-' => {}
            b'(' | b'<' | b'[' | b'{' => depth += 1,
            b')' | b'>' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    let mut out = Vec::new();
    for part in parts {
        let part = std::str::from_utf8(part).expect("ASCII params");
        let Some(colon) = part.find(':') else {
            continue;
        };
        let name = part[..colon].trim().trim_start_matches("mut ").trim();
        if name.is_empty() || !name.bytes().all(is_ident) || part[colon..].starts_with("::") {
            continue;
        }
        let ty: String = part[colon + 1..]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        out.push((name.to_string(), ty));
    }
    out
}

/// Is `ty` (flattened) a reference to `Viewer`: `&Viewer`, `&epigraph_db::Viewer`,
/// `&epigraph_db::visibility::Viewer`?
fn is_viewer_ref(ty: &str) -> bool {
    let Some(rest) = ty.strip_prefix('&') else {
        return false;
    };
    let rest = rest.trim_start_matches("'_").trim_start_matches("mut");
    rest == "Viewer"
        || (rest.ends_with("::Viewer") && rest.bytes().all(|c| is_ident(c) || c == b':'))
}

/// Every viewer-holding `fn`: one whose parameters destructure
/// `ViewerExtractor(<ident>)` (a handler), or one with an `<ident>: &Viewer`
/// parameter (a route helper a handler delegates its viewer to). A handler
/// that passes `&viewer` to a helper counts that call as viewed, so the
/// helper's own body has to be measured too, or a raw-pool read inside it
/// would be invisible.
fn handlers(code: &str, sql: &str) -> Vec<Handler> {
    let s = code.as_bytes();
    let excluded = excluded_spans(code, sql);
    let mut out = Vec::new();
    for at in words(code, "fn", 0, s.len()) {
        if excluded.iter().any(|&(a, b)| a <= at && at <= b) {
            continue;
        }
        let mut j = skip_ws(s, at + 2);
        let name = ident_at(s, j).to_string();
        if name.is_empty() {
            continue;
        }
        j = skip_ws(s, j + name.len());
        if j < s.len() && s[j] == b'<' {
            j = skip_ws(s, close_of(s, j) + 1);
        }
        if j >= s.len() || s[j] != b'(' {
            continue;
        }
        let params_end = close_of(s, j);
        let params = &code[j..=params_end];
        let p = params.as_bytes();
        let mut viewer = None;
        for k in words(params, "ViewerExtractor", 0, p.len()) {
            let m = skip_ws(p, k + "ViewerExtractor".len());
            if m < p.len() && p[m] == b'(' {
                let v_at = skip_ws(p, m + 1);
                let v = ident_at(p, v_at);
                let after = skip_ws(p, v_at + v.len());
                if !v.is_empty() && after < p.len() && p[after] == b')' {
                    viewer = Some(v.to_string());
                    break;
                }
            }
        }
        let typed = typed_params(params);
        if viewer.is_none() {
            viewer = typed
                .iter()
                .find(|(_, ty)| is_viewer_ref(ty))
                .map(|(n, _)| n.clone());
        }
        let Some(viewer) = viewer else { continue };
        let pools = typed
            .iter()
            .filter(|(_, ty)| ty.contains("PgPool"))
            .map(|(n, _)| n.clone())
            .collect();
        let conns = typed
            .iter()
            .filter(|(_, ty)| {
                ["PgConnection", "ScopedRead", "ScopedTx", "Transaction<"]
                    .iter()
                    .any(|t| ty.contains(t))
            })
            .map(|(n, _)| n.clone())
            .collect();
        let (Some(brace), semi) = (find(s, b"{", params_end), find(s, b";", params_end)) else {
            continue;
        };
        if semi.is_some_and(|semi| semi < brace) {
            continue;
        }
        out.push(Handler {
            name,
            viewer,
            body: (brace, close_of(s, brace)),
            pools,
            conns,
        });
    }
    out
}

/// `let [mut] <name> [: T] = <rhs>;` bindings in `[a, b)`, as
/// `(name, is_mut, let_offset, rhs_start, rhs_end)`, plus the refutable
/// `if let` / `while let` form [`if_let_binding`] reads.
fn lets(code: &str, a: usize, b: usize) -> Vec<(String, bool, usize, usize, usize)> {
    let s = code.as_bytes();
    let mut out = Vec::new();
    for at in words(code, "let", a, b) {
        if let Some(binding) = if_let_binding(code, at, b) {
            out.push(binding);
            continue;
        }
        let mut j = skip_ws(s, at + 3);
        let mut is_mut = false;
        if s[j..].starts_with(b"mut") && !is_ident(s[j + 3]) {
            is_mut = true;
            j = skip_ws(s, j + 3);
        }
        let name = ident_at(s, j).to_string();
        if name.is_empty() {
            continue;
        }
        j = skip_ws(s, j + name.len());
        if j < b && s[j] == b':' {
            let mut depth = 0i32;
            while j < b {
                match s[j] {
                    b'(' | b'<' | b'[' => depth += 1,
                    b')' | b'>' | b']' => depth -= 1,
                    b'=' if depth <= 0 && s[j + 1] != b'>' => break,
                    b';' => break,
                    _ => {}
                }
                j += 1;
            }
        }
        if j >= b || s[j] != b'=' || matches!(s[j + 1], b'=' | b'>') {
            continue;
        }
        let rhs_start = j + 1;
        let (mut depth, mut k) = (0i32, rhs_start);
        while k < b {
            match s[k] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth < 0 {
                        break;
                    }
                }
                b';' if depth == 0 => break,
                _ => {}
            }
            k += 1;
        }
        out.push((name, is_mut, at, rhs_start, k));
    }
    out
}

/// The `let` at `at` as `if let <Ctor>([mut] <name>) = <rhs> {` (or `while
/// let`), `<Ctor>` one of `Ok` / `Some` / `Err`: the binding a connection
/// constructor's result is unwrapped into (`if let Ok(mut tx) =
/// state.write_as(..)`). The right-hand side is the scrutinee, which ends at the
/// `{` that opens the body at bracket depth 0 (a scrutinee cannot be a bare
/// struct literal, so that `{` is the body's). Any other shape is `None`.
fn if_let_binding(code: &str, at: usize, b: usize) -> Option<(String, bool, usize, usize, usize)> {
    let s = code.as_bytes();
    let mut k = at;
    while k > 0 && s[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    let mut w = k;
    while w > 0 && is_ident(s[w - 1]) {
        w -= 1;
    }
    if !matches!(&code[w..k], "if" | "while") {
        return None;
    }
    let mut j = skip_ws(s, at + 3);
    let ctor = ident_at(s, j);
    if !matches!(ctor, "Ok" | "Some" | "Err") {
        return None;
    }
    j = skip_ws(s, j + ctor.len());
    if j >= b || s[j] != b'(' {
        return None;
    }
    j = skip_ws(s, j + 1);
    let mut is_mut = false;
    if s[j..].starts_with(b"mut") && !is_ident(s[j + 3]) {
        is_mut = true;
        j = skip_ws(s, j + 3);
    }
    let name = ident_at(s, j).to_string();
    if name.is_empty() {
        return None;
    }
    j = skip_ws(s, j + name.len());
    if j >= b || s[j] != b')' {
        return None;
    }
    j = skip_ws(s, j + 1);
    if j >= b || s[j] != b'=' || matches!(s[j + 1], b'=' | b'>') {
        return None;
    }
    let rhs_start = j + 1;
    let (mut depth, mut k) = (0i32, rhs_start);
    while k < b {
        match s[k] {
            b'{' if depth == 0 => break,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            _ => {}
        }
        k += 1;
    }
    Some((name, is_mut, at, rhs_start, k))
}

const CONNECTION_CTORS: &[&str] = &[
    "read_as(",
    "write_as(",
    "begin_claim_write(",
    "begin_as(",
    "acquire_as(",
    "maintenance(",
    "Connection::begin(",
    ".begin()",
    ".acquire()",
];
/// Callees that take a connection by value only to END it: `drop`, and the
/// route helpers that commit or roll back a stamped read or a savepoint and
/// run no statement of their own (`routes::finish_scoped_read`,
/// `belief.rs::finish_savepoint`). A connection handed to one of these is not
/// a database call. Adding a name here is a review, like a [`REVIEWED`] entry:
/// the helper must read and write nothing.
const CONNECTION_FINISHERS: &[&str] = &["drop", "finish_scoped_read", "finish_savepoint"];

/// Whether the whitespace-free right-hand side `flat` calls a connection
/// constructor at bracket depth 0, i.e. the binding IS that connection rather
/// than a value computed in a block or an argument that used one.
fn ctor_at_depth_0(flat: &str) -> bool {
    let s = flat.as_bytes();
    let mut depth = 0i32;
    for i in 0..s.len() {
        match s[i] {
            b'(' | b'[' | b'{' => {
                if depth == 0 && CONNECTION_CTORS.iter().any(|c| flat[..=i].ends_with(c)) {
                    return true;
                }
                depth += 1;
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                // `.begin()` / `.acquire()` close at depth 0.
                if depth == 0 && CONNECTION_CTORS.iter().any(|c| flat[..=i].ends_with(c)) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

const STATE_DB_METHODS: &[&str] = &["read_as", "write_as", "begin_claim_write"];
const TERMINALS: &[&str] = &[
    "fetch_one",
    "fetch_all",
    "fetch_optional",
    "fetch",
    "execute",
];
const KEYWORDS: &[&str] = &[
    "if", "match", "while", "for", "return", "in", "loop", "move", "async", "await", "let", "else",
];

fn has_word(hay: &str, word: &str) -> bool {
    !words(hay, word, 0, hay.len()).is_empty()
}

/// `Viewer` methods that hand on the WHOLE viewer (its predicate, its bind, or
/// a scoped copy of it). Any other method is a scalar projection.
const WHOLE_VIEWER_METHODS: &[&str] = &[
    "clone",
    "detach_scoped",
    "splice",
    "splice_write",
    "group_bind",
    "writable_bind",
    "render_predicate",
    "render_edge_predicate",
    "render_writable_predicate",
];

/// Does `region` spend the viewer `v` as a whole value: the bare identifier
/// (`&viewer`, `viewer,`, `viewer)`), or one of [`WHOLE_VIEWER_METHODS`] on it?
/// A scalar projection (`viewer.principal()`, `viewer.writable_groups()`) is
/// not a spend: a raw-pool read keyed on the caller's id filters nothing.
fn spends_viewer(region: &str, v: &str) -> bool {
    let s = region.as_bytes();
    words(region, v, 0, s.len()).into_iter().any(|p| {
        let q = skip_ws(s, p + v.len());
        if s.get(q) != Some(&b'.') {
            return true;
        }
        let m_at = skip_ws(s, q + 1);
        WHOLE_VIEWER_METHODS.contains(&ident_at(s, m_at))
    })
}

/// The path written immediately before the `(` at `open`, and where it starts.
fn callee_before(s: &[u8], open: usize) -> (String, usize) {
    let mut j = open as isize - 1;
    while j >= 0 && s[j as usize].is_ascii_whitespace() {
        j -= 1;
    }
    // A turbofish `::<..>` between the path and the call.
    if j >= 0 && s[j as usize] == b'>' {
        let mut depth = 0;
        while j >= 0 {
            match s[j as usize] {
                b'>' => depth += 1,
                b'<' => {
                    depth -= 1;
                    if depth == 0 {
                        j -= 1;
                        break;
                    }
                }
                _ => {}
            }
            j -= 1;
        }
        if j >= 1 && &s[(j - 1) as usize..=j as usize] == b"::" {
            j -= 2;
        }
    }
    let end = (j + 1) as usize;
    while j >= 0 && (is_ident(s[j as usize]) || s[j as usize] == b':') {
        j -= 1;
    }
    let start = (j + 1) as usize;
    (
        std::str::from_utf8(&s[start..end])
            .expect("ASCII path")
            .to_string(),
        start,
    )
}

/// The innermost function or method call whose argument list contains `p`,
/// skipping tuple-struct constructors (`Some(..)`, `State(..)`), keywords and
/// bare tuples. `None` when `p` sits in a block or a struct literal first.
fn enclosing_call(s: &[u8], p: usize, lo: usize) -> Option<(String, usize)> {
    let mut i = p;
    let mut depth = 0usize;
    while i > lo {
        i -= 1;
        match s[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => {
                if depth > 0 {
                    depth -= 1;
                    continue;
                }
                if s[i] != b'(' {
                    return None;
                }
                let (callee, _) = callee_before(s, i);
                let last = callee.rsplit("::").next().unwrap_or("");
                let constructor = !callee.contains("::")
                    && callee
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_uppercase);
                if callee.is_empty() || KEYWORDS.contains(&last) || constructor {
                    continue;
                }
                return Some((callee, i));
            }
            _ => {}
        }
    }
    None
}

/// The first word of the first string literal in `[a, b)` of the `sql` view.
fn first_literal_word(sql: &str, a: usize, b: usize) -> Option<String> {
    let q = sql.as_bytes();
    let quote = find(q, b"\"", a).filter(|&x| x < b)?;
    let start = skip_ws(q, quote + 1);
    let word: String = q[start..]
        .iter()
        .take_while(|c| c.is_ascii_alphabetic())
        .map(|&c| c as char)
        .collect();
    (!word.is_empty()).then(|| word.to_ascii_uppercase())
}

type Lets = Vec<(String, bool, usize, usize, usize)>;

/// The RHS span of the last `let <name>` before `before`.
fn resolve_let(lets: &Lets, name: &str, before: usize) -> Option<(usize, usize)> {
    lets.iter()
        .filter(|(n, _, at, _, _)| n == name && *at < before)
        .map(|&(_, _, _, a, b)| (a, b))
        .next_back()
}

/// Is `[a, z)` one expression: no `;` outside brackets, never closing more
/// than it opened?
fn same_expression(s: &[u8], a: usize, z: usize) -> bool {
    let mut depth = 0i32;
    for &c in &s[a..z] {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            b';' if depth == 0 => return false,
            _ => {}
        }
    }
    depth == 0
}

/// Label a `sqlx` chain ending in `terminal` (whose name starts at `term_at`),
/// and return the extra text (bindings it reads) that counts toward its spend.
fn chain_label(
    code: &str,
    sql: &str,
    body_start: usize,
    term_at: usize,
    terminal: &str,
    lets: &Lets,
) -> (String, String) {
    let s = code.as_bytes();
    let mut extra = String::new();
    let mut head = None;
    if let Some(cand) = code[body_start..term_at]
        .rfind("sqlx")
        .map(|p| body_start + p)
    {
        if !words(code, "sqlx", cand, cand + 1).is_empty() && same_expression(s, cand, term_at) {
            head = Some(cand);
        }
    }
    if head.is_none() {
        // `<receiver>.fetch_one(..)`: resolve the receiver's binding.
        let mut k = term_at - 1;
        while s[k].is_ascii_whitespace() {
            k -= 1;
        }
        if s[k] == b'.' {
            let mut j = k - 1;
            while s[j].is_ascii_whitespace() {
                j -= 1;
            }
            let end = j + 1;
            while is_ident(s[j]) {
                j -= 1;
            }
            let receiver = &code[j + 1..end];
            if let Some((a, b)) = resolve_let(lets, receiver, j) {
                extra.push_str(&code[a..b]);
                if let Some(p) = code[a..b].find("sqlx") {
                    head = Some(a + p);
                }
            }
        }
    }
    let Some(head) = head else {
        return (format!("?.{terminal}"), extra);
    };
    let mut op = skip_ws(s, head + 4);
    op = skip_ws(s, op + 2); // `::`
    let fun = ident_at(s, op).to_string();
    op = skip_ws(s, op + fun.len());
    if s[op..].starts_with(b"::") {
        op = skip_ws(s, op + 2);
        if s[op] == b'<' {
            op = skip_ws(s, close_of(s, op) + 1);
        }
    }
    if s[op] != b'(' {
        return (format!("sqlx::{fun}(?).{terminal}"), extra);
    }
    let close = close_of(s, op);
    let mut verb = first_literal_word(sql, op, close);
    if verb.is_none() {
        let arg = code[op + 1..close].trim().trim_start_matches('&').trim();
        if !arg.is_empty() && arg.bytes().all(is_ident) {
            if let Some((a, b)) = resolve_let(lets, arg, op) {
                extra.push_str(&code[a..b]);
                verb = first_literal_word(sql, a, b);
            }
        }
    }
    (
        format!(
            "sqlx::{fun}({}).{terminal}",
            verb.as_deref().unwrap_or("dynamic")
        ),
        extra,
    )
}

/// Every database call in `h`'s body as `(label, viewed)`, except calls inside
/// the `nested` spans (the bodies of viewer-holding fns declared inside this
/// one, which are measured on their own).
fn db_calls(code: &str, sql: &str, h: &Handler, nested: &[(usize, usize)]) -> Vec<(String, bool)> {
    let s = code.as_bytes();
    let (b, e) = h.body;
    let bindings: Lets = lets(code, b, e)
        .into_iter()
        .filter(|(_, _, at, _, _)| !nested.iter().any(|&(x, y)| x <= *at && *at <= y))
        .collect();
    let mut pool_aliases: Vec<String> = h.pools.clone();
    let mut conns: Vec<String> = h.conns.clone();
    let mut repos: Vec<(String, String)> = Vec::new();
    // The let-bound connections (not the parameters, measured below).
    let mut let_conns: Vec<String> = Vec::new();
    for (name, is_mut, _, ra, rb) in &bindings {
        let rhs = &code[*ra..*rb];
        let flat: String = rhs.chars().filter(|c| !c.is_whitespace()).collect();
        let names_pool = has_word(rhs, "state") || pool_aliases.iter().any(|a| has_word(rhs, a));
        if matches!(
            flat.as_str(),
            "&state.db_pool" | "state.db_pool" | "state.db_pool.clone()" | "&state.db_pool.clone()"
        ) {
            pool_aliases.push(name.clone());
            continue;
        }
        if let Some(new_at) = flat.find("::new(") {
            let path = &flat[..new_at];
            if !path.is_empty() && path.bytes().all(|c| is_ident(c) || c == b':') && names_pool {
                let ty = path.rsplit("::").next().unwrap_or(path).to_string();
                repos.push((name.clone(), ty));
                continue;
            }
        }
        let from_ctor = CONNECTION_CTORS.iter().any(|c| flat.contains(c));
        // A `mut` binding is a connection when its right-hand side names one
        // (a constructor, a deref, state or another connection). A by-value
        // binding only when its right-hand side IS a constructor call (one
        // at bracket depth 0): `let x = state.config..` stays a value, and so
        // does `let owner = match .. { .. acquire() .. }`, whose connection
        // lives and dies inside the block.
        if (*is_mut
            && (from_ctor
                || flat.contains("&mut*")
                || names_pool
                || conns.iter().any(|c| has_word(rhs, c))))
            || (!*is_mut && ctor_at_depth_0(&flat))
        {
            conns.push(name.clone());
            let_conns.push(name.clone());
        }
    }

    // open-paren offset -> (label, is a plain call whose label needs resolving)
    let mut calls: BTreeMap<usize, (String, bool)> = BTreeMap::new();
    let enclose = |calls: &mut BTreeMap<usize, (String, bool)>, p: usize| {
        if let Some((callee, open)) = enclosing_call(s, p, b) {
            calls.entry(open).or_insert((callee, true));
        }
    };
    // `.<method>(` right after offset `q`: `Some((method, open_paren))`.
    let method_after = |q: usize| -> Option<(String, usize)> {
        let q = skip_ws(s, q);
        if s.get(q) != Some(&b'.') {
            return None;
        }
        let m_at = skip_ws(s, q + 1);
        let m = ident_at(s, m_at).to_string();
        let open = skip_ws(s, m_at + m.len());
        (s.get(open) == Some(&b'(')).then_some((m, open))
    };

    for p in words(code, "state", b, e) {
        let q = skip_ws(s, p + 5);
        if s[q] == b'.' {
            let f_at = skip_ws(s, q + 1);
            let field = ident_at(s, f_at).to_string();
            let after = skip_ws(s, f_at + field.len());
            if field == "db_pool" {
                match method_after(after) {
                    Some((m, open)) if m != "clone" => {
                        calls.entry(open).or_insert((format!("db_pool.{m}"), false));
                    }
                    _ => enclose(&mut calls, p),
                }
            } else if field == "clone" {
                // `state.clone()` handed to a helper.
                enclose(&mut calls, p);
            } else if s[after] == b'(' && STATE_DB_METHODS.contains(&field.as_str()) {
                calls
                    .entry(after)
                    .or_insert((format!("state.{field}"), false));
            }
            continue;
        }
        enclose(&mut calls, p);
    }
    for alias in &pool_aliases {
        for p in words(code, alias, b, e) {
            // The binding itself (`let pool = ..` / `let mut pool = ..`).
            if bindings
                .iter()
                .any(|(n, _, at, _, _)| n == alias && *at < p && p < *at + 12)
            {
                continue;
            }
            match method_after(p + alias.len()) {
                Some((m, open)) if m != "clone" => {
                    calls.entry(open).or_insert((format!("db_pool.{m}"), false));
                }
                _ => enclose(&mut calls, p),
            }
        }
    }
    for p in words(code, "mut", b, e) {
        let mut k = p - 1;
        while k > b && s[k].is_ascii_whitespace() {
            k -= 1;
        }
        if s[k] != b'&' {
            continue;
        }
        let q = skip_ws(s, p + 3);
        if s[q] == b'*' || conns.iter().any(|c| c == ident_at(s, q)) {
            enclose(&mut calls, p);
        }
    }
    for (alias, ty) in &repos {
        for p in words(code, alias, b, e) {
            if let Some((m, open)) = method_after(p + alias.len()) {
                calls.entry(open).or_insert((format!("{ty}::{m}"), false));
            }
        }
    }
    // A let-bound connection handed on whole, as a bare argument
    // (`Repo::finish(tx, id)`): the callee owns the connection. Not
    // `drop(tx)`, and not a method on it (`tx.commit()`, not an argument).
    for conn in &let_conns {
        for p in words(code, conn, b, e) {
            let mut k = p;
            while k > b && s[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            let after = skip_ws(s, p + conn.len());
            let bare = k > b && matches!(s[k - 1], b'(' | b',') && matches!(s[after], b')' | b',');
            if !bare {
                continue;
            }
            if let Some((callee, open)) = enclosing_call(s, p, b) {
                let last = callee.rsplit("::").next().unwrap_or(&callee);
                if !CONNECTION_FINISHERS.contains(&last) {
                    calls.entry(open).or_insert((callee, true));
                }
            }
        }
    }
    // A connection parameter handed on as it is (`Repo::get(conn, id)`).
    for conn in &h.conns {
        for p in words(code, conn, b, e) {
            enclose(&mut calls, p);
        }
    }
    calls.retain(|&open, _| !nested.iter().any(|&(x, y)| x <= open && open <= y));

    let mut out = Vec::new();
    for (&open, (callee, plain)) in &calls {
        let close = close_of(s, open);
        let mut region = code[open..=close].to_string();
        let last = callee.rsplit("::").next().unwrap_or(callee);
        let label = if *plain && TERMINALS.contains(&last) {
            let (_, term_at) = callee_before(s, open);
            let (label, extra) = chain_label(code, sql, b, term_at, last, &bindings);
            let chain_start = code[b..term_at]
                .rfind("sqlx")
                .map(|x| b + x)
                .filter(|&x| same_expression(s, x, term_at))
                .unwrap_or(term_at);
            region = format!("{extra}{}", &code[chain_start..=close]);
            label
        } else if *plain {
            let parts: Vec<&str> = callee.split("::").collect();
            parts[parts.len().saturating_sub(2)..].join("::")
        } else {
            callee.clone()
        };
        out.push((label, spends_viewer(&region, &h.viewer)));
    }
    out
}

/// `(file, handler) -> sorted unviewed labels`, for every handler with any,
/// plus the population size `(handlers, calls)`.
type Measured = BTreeMap<(String, String), Vec<String>>;

/// Every viewer-holding fn measured, as `(file, fn)`.
type Population = std::collections::BTreeSet<(String, String)>;

fn measure_source(
    file: &str,
    src: &str,
    out: &mut Measured,
    pop: &mut Population,
) -> (usize, usize) {
    let (code, sql) = views(src);
    let hs = handlers(&code, &sql);
    let mut n_calls = 0;
    for h in &hs {
        pop.insert((file.to_string(), h.name.clone()));
        let nested: Vec<(usize, usize)> = hs
            .iter()
            .map(|o| o.body)
            .filter(|&(x, y)| h.body.0 < x && y < h.body.1)
            .collect();
        let calls = db_calls(&code, &sql, h, &nested);
        n_calls += calls.len();
        let mut unviewed: Vec<String> = calls
            .into_iter()
            .filter(|(_, viewed)| !viewed)
            .map(|(l, _)| l)
            .collect();
        if !unviewed.is_empty() {
            let entry = out.entry((file.to_string(), h.name.clone())).or_default();
            entry.append(&mut unviewed);
            entry.sort();
        }
    }
    (hs.len(), n_calls)
}

fn measure_tree() -> (Measured, usize, usize, Population) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("read routes dir")
        .map(|e| e.expect("dir entry").path())
        .collect();
    files.sort();
    let mut out = Measured::new();
    let mut pop = Population::new();
    let (mut n_handlers, mut n_calls, mut n_files) = (0, 0, 0);
    for path in files {
        if path.is_dir() {
            let nested_rs = std::fs::read_dir(&path).expect("read nested dir").any(|e| {
                e.expect("entry")
                    .path()
                    .extension()
                    .is_some_and(|x| x == "rs")
            });
            assert!(
                !nested_rs,
                "{} holds Rust sources this lint does not walk; extend measure_tree",
                path.display()
            );
            continue;
        }
        if path.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        n_files += 1;
        let name = path.file_name().and_then(|n| n.to_str()).expect("utf-8");
        let src = std::fs::read_to_string(&path).expect("read route file");
        let (h, c) = measure_source(name, &src, &mut out, &mut pop);
        n_handlers += h;
        n_calls += c;
    }
    assert!(
        n_files > 40,
        "found {n_files} route files; wrong directory?"
    );
    (out, n_handlers, n_calls, pop)
}

fn reviewed() -> Measured {
    let mut out = Measured::new();
    for (file, handler, labels) in REVIEWED {
        let mut v: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
        v.sort();
        let prev = out.insert(((*file).to_string(), (*handler).to_string()), v);
        assert!(prev.is_none(), "REVIEWED lists {file}::{handler} twice");
    }
    out
}

fn multiset_diff(a: &[String], b: &[String]) -> Vec<String> {
    let mut rest = b.to_vec();
    let mut out = Vec::new();
    for x in a {
        if let Some(i) = rest.iter().position(|y| y == x) {
            rest.remove(i);
        } else {
            out.push(x.clone());
        }
    }
    out
}

#[test]
fn every_unviewed_database_call_in_a_viewer_handler_is_reviewed() {
    let (measured, _, _, _) = measure_tree();
    let want = reviewed();
    let mut report = String::new();
    let keys: std::collections::BTreeSet<_> = measured.keys().chain(want.keys()).collect();
    for key in keys {
        let got = measured.get(key).cloned().unwrap_or_default();
        let exp = want.get(key).cloned().unwrap_or_default();
        let new = multiset_diff(&got, &exp);
        let gone = multiset_diff(&exp, &got);
        if !new.is_empty() || !gone.is_empty() {
            report.push_str(&format!(
                "  {}::{}\n    NEW (unreviewed, no viewer in its arguments): {new:?}\n    \
                 GONE (lower REVIEWED): {gone:?}\n    measured: {got:?}\n",
                key.0, key.1
            ));
        }
    }
    assert!(
        report.is_empty(),
        "viewer-holding handlers' unviewed database calls drifted from REVIEWED.\n\
         A NEW call is a read or write that does not receive the handler's viewer: \
         give it the viewer, or read it and register it with a reason. A GONE call \
         must be removed from REVIEWED.\n{report}"
    );
}

/// The population is the whole viewer-holding surface, not a corner of it. A
/// scanner that silently stopped recognising handlers or calls would pass the
/// exact-set test above with an empty register.
#[test]
fn the_scanner_sees_the_whole_viewer_surface() {
    let (measured, handlers, calls, pop) = measure_tree();
    eprintln!(
        "population: {handlers} viewer-holding fns, {calls} database calls, {} with an \
         unviewed call, {} unviewed calls",
        measured.len(),
        measured.values().map(Vec::len).sum::<usize>()
    );
    // Route helpers a handler delegates its viewer to, including one nested in
    // a handler (edges.rs) and one whose viewer is not called `viewer`.
    for (file, helper) in [
        ("claims.rs", "create_claim_core"),
        ("crud.rs", "require_readable_claim"),
        ("edges.rs", "build_evidence_chains"),
        ("edges.rs", "evidence_by_relationship"),
        ("graph_query_utils.rs", "load_subgraph_conn"),
        ("lineage.rs", "get_ancestor_lineage"),
        ("privatization.rs", "resolve_seeds"),
        ("submit.rs", "persist_packet"),
    ] {
        assert!(
            pop.contains(&(file.to_string(), helper.to_string())),
            "{file}::{helper} takes a `&Viewer` and must be in the measured population"
        );
    }
    assert!(
        handlers >= 160,
        "found {handlers} viewer-holding fns (handlers and route helpers); measured 176 \
         on 2026-10-26, 192 on 2026-10-29"
    );
    assert!(
        calls >= 700,
        "found {calls} database calls in them; measured 768 on 2026-10-26, 827 on 2026-10-29"
    );
    assert!(
        measured.len() >= 80,
        "found {} viewer-holding fns with an unviewed call; measured 102 on 2026-10-26, 116 on \
         2026-10-29",
        measured.len()
    );
}

fn unviewed_in(src: &str) -> Measured {
    let mut out = Measured::new();
    measure_source("fixture.rs", src, &mut out, &mut Population::new());
    out
}

fn labels(m: &Measured, handler: &str) -> Vec<String> {
    m.get(&("fixture.rs".to_string(), handler.to_string()))
        .cloned()
        .unwrap_or_default()
}

/// The shapes this lint exists for, and the ones it must not be fooled by.
#[test]
fn the_scanner_distinguishes_the_spend_from_a_side_read() {
    let src = r##"
pub async fn b1_shape(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    // The viewer is spent on a scalar ...
    let n = ClaimRepository::count_visible(&state.db_pool, &viewer).await?;
    // ... and the content comes from the raw pool.
    let row: (String,) = sqlx::query_as("SELECT content FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(&state.db_pool)
        .await?;
    Ok(row)
}

pub async fn fixed_shape(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    let mut read = state.read_as(&viewer).await?;
    let row = ClaimRepository::content_and_properties(&mut *read, &viewer, id).await?;
    let sql = viewer.splice("SELECT c.id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */", 2);
    let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(id);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    let _ = q.fetch_optional(&mut *read).await?;
    Ok(row)
}

pub async fn aliases(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
) -> R {
    let pool = &state.db_pool;
    let a = MethodRepository::get(pool, id).await?;
    let repo = epigraph_db::MatchCandidateRepo::new(state.db_pool.clone());
    let b = repo.list(10).await?;
    let c = helper(&state, id).await?;
    let mut tx = pool.begin().await?;
    let d = sqlx::query("UPDATE claims SET x = 1").execute(&mut *tx).await?;
    Ok((a, b, c, d))
}

pub async fn decoys(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
) -> R {
    let a = Repo::get(&state.db_pool, /* &viewer, */ id).await?;
    let b = Repo::get(&state.db_pool, id).await?; // &viewer
    let c = Repo::log(&state.db_pool, "viewer").await?;
    Ok((a, b, c))
}

pub async fn scalar_projection(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
) -> R {
    // The caller's id is not a predicate: this read filters nothing.
    let a = Repo::get(&state.db_pool, viewer.principal()).await?;
    let b = Repo::in_groups(&state.db_pool, viewer
        .writable_groups()).await?;
    // A scoped copy, a clone and the bind still carry the whole viewer.
    let c = Repo::get_as(&state.db_pool, &viewer.clone()).await?;
    let d = Repo::get_as(&state.db_pool, viewer.detach_scoped()).await?;
    let e = Repo::get_in(&state.db_pool, viewer
        .group_bind()).await?;
    Ok((a, b, c, d, e))
}

pub async fn other_name(
    ViewerExtractor(status_viewer): ViewerExtractor,
    State(state): State<AppState>,
) -> R {
    let viewer = 1;
    Repo::get(&state.db_pool, viewer).await
}

#[cfg(not(feature = "db"))]
pub async fn b1_shape(ViewerExtractor(viewer): ViewerExtractor, State(state): State<AppState>) -> R {
    Repo::get(&state.db_pool).await
}

#[cfg(test)]
mod tests {
    async fn in_tests(ViewerExtractor(viewer): ViewerExtractor, State(state): State<AppState>) {
        Repo::get(&state.db_pool).await
    }
}
"##;
    let m = unviewed_in(src);
    assert_eq!(
        labels(&m, "b1_shape"),
        vec!["sqlx::query_as(SELECT).fetch_one".to_string()],
        "the B1 shape: the raw-pool content read is the one unviewed call (and the \
         cfg(not(db)) stub arm adds nothing)"
    );
    assert!(
        labels(&m, "fixed_shape").is_empty(),
        "every call in the fixed shape receives the viewer, through its arguments or \
         through the spliced SQL binding it reads: {:?}",
        labels(&m, "fixed_shape")
    );
    assert_eq!(
        labels(&m, "aliases"),
        vec![
            "MatchCandidateRepo::list",
            "MatchCandidateRepo::new",
            "MethodRepository::get",
            "db_pool.begin",
            "helper",
            "sqlx::query(UPDATE).execute",
        ],
        "a pool alias, a repo object, a helper handed AppState, a raw transaction and a \
         statement on it are all database calls"
    );
    assert_eq!(
        labels(&m, "decoys"),
        vec!["Repo::get", "Repo::get", "Repo::log"],
        "a viewer named in a comment or a string is not a spend"
    );
    assert_eq!(
        labels(&m, "scalar_projection"),
        vec!["Repo::get", "Repo::in_groups"],
        "a scalar projection of the viewer (its principal, its writable groups) is not \
         a spend; a clone, a scoped copy or its group bind is"
    );
    assert_eq!(
        labels(&m, "other_name"),
        vec!["Repo::get"],
        "the spend is of the handler's OWN viewer variable, not of any `viewer` word"
    );
    assert!(
        !m.contains_key(&("fixture.rs".to_string(), "in_tests".to_string())),
        "a #[cfg(test)] item is not a handler"
    );
}

/// A route helper a handler hands its viewer to is measured on its own: its pool, connection and `AppState`
/// parameters are database handles, its own `&Viewer` parameter (whatever it
/// is called) is the viewer, and a helper declared inside a handler is
/// measured once, as itself.
#[test]
fn the_scanner_measures_route_helpers() {
    let src = r##"
async fn state_helper(state: &AppState, viewer: &epigraph_db::Viewer, id: Uuid) -> R {
    let ok = Repo::get_as(&state.db_pool, viewer, id).await?;
    let raw = Repo::is_member(&state.db_pool, id).await?;
    Ok((ok, raw))
}

async fn pool_helper(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    id: Uuid,
) -> R {
    let ok = Repo::get_as(pool, viewer, id).await?;
    let raw = Repo::get(pool, id).await?;
    let mut tx = pool.begin().await?;
    Ok((ok, raw))
}

async fn conn_helper(conn: &mut sqlx::PgConnection, bypass: &Viewer, id: Uuid) -> R {
    let a = Repo::get(conn, id).await?;
    let b = sqlx::query_as("SELECT 1").bind(id).fetch_one(&mut *conn).await?;
    let c = Repo::get_as(&mut *conn, bypass, id).await?;
    Ok((a, b, c))
}

pub async fn outer(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
) -> R {
    async fn inner(conn: &mut sqlx::PgConnection, viewer: &Viewer) -> R {
        Repo::list(conn).await
    }
    let mut read = state.read_as(&viewer).await?;
    inner(&mut *read, &viewer).await
}

async fn not_a_viewer(pool: &PgPool, viewers: &[Viewer], f: impl Fn(u8) -> u8) -> R {
    Repo::get(pool).await
}
"##;
    let m = unviewed_in(src);
    assert_eq!(
        labels(&m, "state_helper"),
        vec!["Repo::is_member"],
        "a helper handed the viewer and AppState: its raw-pool read is reported"
    );
    assert_eq!(
        labels(&m, "pool_helper"),
        vec!["Repo::get", "db_pool.begin"],
        "a helper's `&PgPool` parameter is the pool"
    );
    assert_eq!(
        labels(&m, "conn_helper"),
        vec!["Repo::get", "sqlx::query_as(SELECT).fetch_one"],
        "a helper's connection parameter, passed bare or dereferenced, is a connection, \
         and its `&Viewer` parameter is the viewer whatever its name"
    );
    assert!(
        labels(&m, "outer").is_empty(),
        "the nested helper's calls are not the outer handler's: {:?}",
        labels(&m, "outer")
    );
    assert_eq!(
        labels(&m, "inner"),
        vec!["Repo::list"],
        "a helper nested in a handler is measured as itself"
    );
    assert!(
        !m.contains_key(&("fixture.rs".to_string(), "not_a_viewer".to_string())),
        "a slice of viewers is not a viewer parameter"
    );
}

/// A stamped connection is NOT a spend (see the module doc): a read on
/// `read_as(&viewer)` that does not pass the viewer is measured unviewed, while
/// the `let` binding that names the viewer DOES count for a `sqlx` chain that
/// reads it (the spliced SQL). The two rules sit side by side, so both are
/// pinned in one fixture.
#[test]
fn the_scanner_does_not_count_a_stamped_connection_as_a_spend() {
    let src = r##"
pub async fn stamped(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    // Row security on the stamped connection, and no in-query predicate.
    let mut read = state.read_as(&viewer).await?;
    let row = Repo::get(&mut *read, id).await?;
    let raw = sqlx::query_scalar::<_, Uuid>("SELECT id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *read)
        .await?;
    // The spliced statement on the same connection IS a spend.
    let sql = viewer.splice("SELECT c.id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */", 2);
    let spliced = sqlx::query_scalar::<_, Uuid>(&sql).bind(id).fetch_optional(&mut *read).await?;
    Ok((row, raw, spliced))
}
"##;
    let m = unviewed_in(src);
    assert_eq!(
        labels(&m, "stamped"),
        vec!["Repo::get", "sqlx::query_scalar(SELECT).fetch_optional"],
        "reads on a connection stamped with the viewer are measured unviewed unless \
         the viewer reaches the statement; stamping is row security only"
    );
}

/// A connection bound by a refutable pattern, `if let Ok(mut tx) = <ctor>` /
/// `while let Some(mut c) = <ctor>`, is a connection like a `let mut` one:
/// a call handed `&mut tx` is measured (backlog 109ead0f). Its right-hand side
/// is the scrutinee only, which ends at the `{` that opens the body, so a
/// pool read inside the body does not make the binding a connection.
#[test]
fn the_scanner_sees_a_connection_bound_by_if_let() {
    let src = r##"
pub async fn if_let_write(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    if let Ok(mut tx) = state.write_as(&viewer, "if_let_write").await {
        if Repo::write(&mut tx, id).await.is_ok() {
            let _ = tx.commit().await;
        }
    }
    if let Ok(mut tx) = state.write_as(&viewer, "viewed").await {
        let _ = Repo::write_as(&mut tx, &viewer, id).await;
    }
    while let Some(mut conn) = state.db_pool.try_acquire() {
        Repo::drain(&mut conn).await;
    }
    Ok(())
}

pub async fn if_let_decoys(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    // Not a connection: the scrutinee names neither state nor a connection.
    if let Ok(mut guard) = lock.write() {
        touch(&mut guard);
    }
    // The scrutinee ends at the body's `{`: the pool read inside the body
    // does not make `n` a connection.
    if let Some(mut n) = counter.next() {
        let _ = Repo::get(&state.db_pool, id).await;
        bump(&mut n);
    }
    let mut tx = state.write_as(&viewer, "plain").await?;
    Repo::write(&mut tx, id).await?;
    Ok(())
}
"##;
    let m = unviewed_in(src);
    assert_eq!(
        labels(&m, "if_let_write"),
        vec!["Repo::drain", "Repo::write", "db_pool.try_acquire"],
        "a call handed `&mut tx` where `tx` is bound by `if let Ok(mut tx) = <ctor>` \
         (or `while let Some(mut ..)`) is a database call; one that also passes the \
         viewer is viewed"
    );
    assert_eq!(
        labels(&m, "if_let_decoys"),
        vec!["Repo::get", "Repo::write"],
        "an if-let binding from a non-connection scrutinee is not a connection, the \
         scrutinee stops at the body's `{{`, and the `let mut` form is unchanged"
    );
}

/// `if let Err(mut tx) = <ctor>` is a connection binding like `Ok(mut tx)`: a
/// helper that hands an unused connection back as `Err(tx)` (a fast path that
/// did not need it) leaves the caller holding a live connection, and a call
/// handed `&mut tx` from that arm is measured. Red when `Err` is dropped from
/// [`if_let_binding`]'s constructors (backlog d4890b22).
#[test]
fn the_scanner_sees_a_connection_bound_by_if_let_err() {
    let src = r##"
pub async fn if_let_err(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    if let Err(mut tx) = fast_path(state.write_as(&viewer, "if_let_err").await?, id) {
        Repo::write(&mut tx, id).await?;
        tx.commit().await?;
    }
    Ok(())
}
"##;
    let m = unviewed_in(src);
    assert_eq!(
        labels(&m, "if_let_err"),
        vec!["Repo::write"],
        "a call handed `&mut tx` where `tx` is bound by `if let Err(mut tx) = <ctor>` is a \
         database call"
    );
}

/// A connection bound BY VALUE, `if let Ok(tx) = <ctor>` or `let tx = <ctor>`,
/// and handed on as a whole value (`Repo::finish(tx, id)`), is a database call:
/// the callee owns the connection and can write through it. Before backlog
/// d4890b22 only a `mut` binding became a connection and only `&mut x` was
/// measured, so a by-value hand-off escaped the lint. Decoys: a by-value
/// binding of a non-connection (or of a value computed in a block that used
/// one) is not one, a [`CONNECTION_FINISHERS`] callee (`drop(tx)`,
/// `finish_scoped_read(read, ..)`) only ends it, and a method on the
/// connection (`tx.commit()`) is not an argument.
#[test]
fn the_scanner_sees_a_connection_handed_on_by_value() {
    let src = r##"
pub async fn by_value(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    if let Ok(tx) = state.write_as(&viewer, "by_value").await {
        Repo::finish(tx, id).await?;
    }
    let read = state.read_as(&viewer).await?;
    let row = Repo::get_owned(id, read).await?;
    Ok(row)
}

pub async fn by_value_decoys(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> R {
    if let Ok(guard) = lock.read() {
        touch(guard, id);
    }
    let cfg = state.config.limits;
    apply_limits(cfg, id);
    // The connection lives and dies inside the block: `ok` is a value.
    let ok = match id {
        _ => state.read_as(&viewer).await.is_ok(),
    };
    label(ok, id);
    let read = state.read_as(&viewer).await?;
    finish_scoped_read(read, "by_value_decoys").await?;
    if let Ok(tx) = state.write_as(&viewer, "decoy").await {
        Ok(Some(tx.commit().await?))
    } else {
        let tx = state.read_as(&viewer).await?;
        drop(tx);
        Ok(None)
    }
}
"##;
    let m = unviewed_in(src);
    assert_eq!(
        labels(&m, "by_value"),
        vec!["Repo::finish", "Repo::get_owned"],
        "a connection bound by value and handed on whole is a database call"
    );
    assert_eq!(
        labels(&m, "by_value_decoys"),
        Vec::<String>::new(),
        "a by-value binding of a non-connection or of a block's value, a finisher \
         and a method on the connection are not database calls"
    );
}
