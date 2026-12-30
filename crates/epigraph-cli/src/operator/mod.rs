//! `epigraph-operator`: the reviewed, in-repo library of the audited operator
//! verbs. It began as the operator ownership backfill that migration 107 left
//! out of scope; `src/bin/operator.rs` lists the standing verbs it carries now.
//!
//! The ownership subcommands, each dry-run by default:
//!
//! * `link-retired` — call `epigraph_link_retired_agent` for a list of
//!   historical agent identities, so the operator OWNS their claims while the
//!   identities gain zero write authority (107 section 7).
//! * `reown-claims` — move an explicit list of claims (and every row the
//!   tenancy trigger cascades from them) into the operator's personal group,
//!   under a manifest written and fsynced BEFORE the first write.
//! * `reown-reverse` — restore every row a manifest's run moved to the owner it
//!   recorded, as a compare-and-swap against the post-state and neighbour
//!   records the run wrote (a claim something has moved since is HELD, exit
//!   3). Several `--manifest`s are applied newest-first by `created_at`. A
//!   `hide-evidence` manifest is reversed too (unpinned, prior tenancy back).
//! * `hide-evidence` — hide and PIN selected evidence rows on the operator's
//!   claims (Amendment 2; migration 110's `evidence_visibility_pins` keeps
//!   them hidden), under the guards and manifest `hide`'s module doc lists.
//! * `restrict-claims` — move listed PUBLIC claims, and every row that follows
//!   them, into a target group with `visibility = 'group'` (the audited admin
//!   privatization act; see [`restrict`]). `reown-reverse` reverses its
//!   manifest exactly.
//! * `regroup-claims` — move listed claims that are group-private in one
//!   group, and every row that follows only them, to another team or
//!   community group or to the operator's own personal group, keeping `group`
//!   visibility and never making anything public (see [`regroup`]). `reown-reverse` reverses its manifest exactly.
//! * `reown-workflows` — move listed workflow lineages (every generation, the
//!   plan claims they execute, the rows those carry, and their plan edges) out
//!   of a source group into a TEAM group the operator administers, keeping
//!   every row's visibility or narrowing it to the team; or narrow them in
//!   place within their owner group; or, with `--from-visibility group`, move
//!   lineages that are already group-private to another group, private (see
//!   [`reown_workflows`]). `reown-reverse` reverses its manifest exactly, or
//!   refuses it whole when the plan changed or grew since.
//! * `reown-seed claims` / `reown-seed workflows` — re-home what migration
//!   074's seed arm stamped onto the memberless seed group before 216: every
//!   seed-owned claim (and the rows that follow it) to its AUTHOR's own
//!   personal group, and every lineage with a seed-owned generation to a group
//!   the operator names, visibility kept, reporting what stays (see
//!   [`reown_seed`]). `reown-reverse` reverses either manifest exactly.
//!
//! And the operator-binding commands (migration 122; see [`bind`]):
//!
//! * `register-human-operator` / `revoke-human-operator` — the audited registry
//!   of who is a human (see [`human`]); an agent can be linked only to one.
//! * `link` — record a LIVE operator link for one agent (by id, or by the
//!   `(model, prompt hash)` identity a stdio `epigraph-mcp` derives), so the
//!   agent is bound to a human operator. Hosts run it before spawning an agent,
//!   because under D9 the agent's own app DSN cannot record the link.
//!
//! * `register-system-agent` — record which agent IS a system role (migration
//!   148), e.g. the workflow-ingest system agent; immutable once applied, and
//!   refused under `--apply` for an agent whose key is no longer the role's
//!   legacy key unless `--key-not-legacy-ok` (see [`system_agent`]).
//! * `arm-operator-binding` — turn enforcement ON, once, after reporting every
//!   unbound agent that wrote recently and every unregistered system role
//!   (see [`arm`]).
//! * `retire-link` — retire ONE existing LIVE link (migration 191): the
//!   audited, idempotent definer flips it to retired, refusing while the agent
//!   still holds a writer row in the operator's group unless
//!   `--revoke-membership` revokes it in the same act (see [`retire_link`]).
//! * `link-legacy-authors` — tie every legacy author to a named human operator with
//!   a RETIRED link, in one audited definer call (see [`legacy`]).
//! * `reown-linked` — move the claims a linked author's OWN personal group owns
//!   into its operator's group, through `reown-claims`' guarded batches (see
//!   [`reown_linked`]).
//!
//! And the platform roles (migration 123; see [`custodian`]):
//!
//! * `grant-role` / `end-role-assignment` / `list-role-assignments` — grant a
//!   registered human `role:platform-custodian` (or `role:auditor`) for an
//!   explicit window, end an assignment, and list them. Every change is
//!   audited by the table's own trigger.
//! * `custodial-supersede` — revise a platform-corpus claim on the custodian's
//!   authority: the act, a `supersede` cascade deferral naming the custodian
//!   and a `platform.custodial_act` audit row naming the assignment, in one
//!   transaction; the edge migration and the belief cascade run from the
//!   deferral in `replay_deferred_cascades`.
//!
//! And a registered human's passkeys (migration 124; see [`passkey`]):
//!
//! * `passkey-enroll` — open a 15-minute enrollment ticket for a registered
//!   human and print its ceremony path, which the human completes on the
//!   device that holds the authenticator.
//! * `list-passkeys` / `revoke-passkey` — list them, and the audited
//!   break-glass revoke (which also ends every live elevation that passkey
//!   confirmed).
//! * `end-elevation` — end one live elevation session now, or every un-ended
//!   session of a person, any person's (migration 125's privileged end;
//!   audited with the required `--reason`); `list-elevations` — find them.
//! * `verify-confirmations` — re-verify every stored passkey confirmation
//!   (elevation tickets, admin acts) offline against its passkey's public key,
//!   the rp id and the origin, and record each that does not verify as a
//!   `platform.confirmation_unverified` row (see [`confirmations`]).
//!
//! And, beside the backfill, two audited scope commands (batch OA1), which take
//! exactly one of `--dry-run` / `--apply`:
//!
//! * `grant-client-scope` / `revoke-client-scope <client-id> <scope>` — add or
//!   remove ONE admin-only scope on a HUMAN's own OAuth client, in both
//!   `allowed_scopes` and `granted_scopes`, with one `security_events` row per
//!   `--apply` (see [`client_scope`]).
//!
//! And the scope of the team-authority read (migration 431, backlog b22dcead;
//! see [`authority_scope`]), a dry run unless `--apply`:
//!
//! * `grant-authority-scope` / `revoke-authority-scope --client <id> --scope
//!   groups:authority --reason TEXT` — add or remove EXACTLY that scope on a
//!   `service` or `human` client (a grant: an active one), in both scope
//!   arrays, with one `security_events` row per change.
//!
//! And the admin-scope arming switch (migration 128; see [`admin_scopes`]):
//!
//! * `arm-admin-scopes` / `disarm-admin-scopes --reason TEXT [--apply]` — turn
//!   enforcement of the admin-only scopes on or off, audited by the switch's
//!   own trigger. Armed, every mint strips them and every path that hands
//!   scopes out refuses them; an admin act then needs an elevation.
//!
//! And a graph cleanup (drain U048; see [`delete_frames`]):
//!
//! * `delete-frames` — remove an explicit list of test or probe `frames` rows
//!   with the companion test-claim rows that cascade from them, refusing every
//!   frame a real claim's BBA, a factor, a child frame, a cached belief or an
//!   edge still depends on. A custodial act since migration 410: `--apply`
//!   names a live `role:platform-custodian` (`--actor`), and the delete
//!   definer writes the `platform.frames_deleted` audit row.
//!
//! And a claim retirement (backlog 83f392fd; migration 395; see
//! [`withdraw_claims`]):
//!
//! * `withdraw-claims` — retire listed claims as WITHDRAWN (no successor, no
//!   `supersedes` link): each current claim is retired through the
//!   deprecation helper, gets a `claim_withdrawals` record, and is made inert
//!   (its outgoing edges' live BBAs on current claims removed, the holders
//!   re-derived), dry run by default, with a manifest and an audit row
//!   (`operator.claims_withdrawn`); `withdraw-claims-reverse` revives exactly
//!   what a manifest's run withdrew.
//!
//! And the typed retirement record of claims retired before it existed
//! (backlog de65d02f; see [`type_retirements`]):
//!
//! * `type-retirements` — classify every retired, untyped claim from its
//!   pointers and edges and write its `retired_kind` / `retired_into` (time
//!   and actor from exact sources only), dry run by default (the count per
//!   class, HAND rows left for a person), batched, with a manifest and an
//!   audit row (`operator.retirements_typed`); `reverse-retirement-types`
//!   clears exactly what a manifest's run wrote.
//! * `retirement-drift`: a read-only check that each typed record agrees with
//!   the pointers and edges its act wrote (see [`retirement_drift`]).
//!
//! And a frame's belief tier (backlog 8773a687; see [`frame_belief_profile`]):
//!
//! * `frame-belief-profile set` — write a frame's `belief_profile` override
//!   object through the engine's validated writer, refusing the write unless
//!   migration 404's trigger queued the recompute of every claim folded on
//!   the frame (ruling a2162099). Audited
//!   (`operator.frame_belief_profile_set`).
//!
//! And a list of claims' cached belief (backlog b21671de; see
//! [`clear_belief_cache`]):
//!
//! * `clear-belief-cache --claims F [--expect-vacuous] [--allow-open-world-loss]` — clear each listed
//!   claim's cache to NULL through `clear_claim_belief`, in one transaction,
//!   each row locked and its before-image recorded in a belief-cache wave
//!   file that `restore_belief_cache --from` undoes by compare-and-swap; dry
//!   run unless `--apply --confirm-count N --wave-out W`. Audited
//!   (`operator.belief_cache_cleared`).
//!
//! And keyless team groups (migration 164; see [`team_group`]):
//!
//! * `create-group --kind team --name N --admin <person>` — a group with no
//!   key material whose admin is a registered human operator. Audited
//!   (`group.team_created`).
//! * `group-member add|remove|set-role` — change its roster: an operated agent
//!   is a member only where its operator writes, the last live admin stays,
//!   and a removal is a revoke. Each act audited (`group.member_*`).
//!   `add --role writer` and `remove` also reach a PERSONAL group for one
//!   member only: the client-allowlisted agent of the group's owner
//!   (migration 235, SR-3 GAP-4); the row lapses with the allowance.
//!
//! And an OAuth cleanup (backlog d3cdd376; see [`dcr_sweep`]):
//!
//! * `sweep-dcr-clients` — revoke the dynamically registered (RFC 7591)
//!   clients that never completed an authorization and are older than a floor
//!   (default 24 h), one `oauth.dcr_client_swept` audit row each;
//!   `list-dcr-clients` — the read-only census behind it.
//!
//! And OAuth client containment (backlog 0454cbcd; see [`client_status`]):
//!
//! * `suspend-client` / `revoke-client --client <id> --reason TEXT` — move ONE
//!   client to `suspended` or (final) `revoked`, revoke every live refresh
//!   chain of it and write one `oauth.client_suspended` / `oauth.client_revoked`
//!   audit row, in one transaction. Access tokens already minted stay valid
//!   until they expire (at most 1 h), which each run prints.
//!
//! And the write-scope re-provision (migration 362, backlog c841b15f; see
//! [`write_scopes`]):
//!
//! * `reprovision-write-scopes --reason TEXT [--apply --confirm-count N
//!   --manifest-out F]` — add `edges:write` and `evidence:write` to every
//!   ACTIVE client holding `claims:write` (both scope arrays) and to each of
//!   its live `claims:write` refresh tokens, one
//!   `oauth.write_scopes_reprovisioned` audit row per client;
//!   `--reverse --manifest F` restores the exact prior arrays.
//!
//! And role-attached agents (migration 264; see [`role_restore`]):
//!
//! * `restore-role-successor --role R --root <agent> --successor <agent>` —
//!   after a role's root identity was detached, attach it by name again (or
//!   keep its live row made by name) and give its running successor the group
//!   back in one audited act: detach the successor's stale succession copy and
//!   attach it by name, only where a copy written fresh from the root's row
//!   would admit it (refused `ROL04` otherwise, nothing written).
//!
//! And privatization plan recovery (backlogs bb682f72, 06cdffaa; see
//! [`privatization`]):
//!
//! * `privatization abort --plan <id>` / `privatization revert --plan <id>` —
//!   the routes' abort and revert writes on the maintenance DSN, attributed to
//!   a custodian (`--actor`, `--assignment`): the recovery for a plan stranded
//!   in `applying` or `reverting`, which keeps `drain_jobs` at exit 5 until it
//!   is aborted. Abort needs the live custodian assignment; revert also needs
//!   the route's target-group conditions (admin of the group, maturity,
//!   plurality).
//! * `privatization purge-sealed-centroids --reason TEXT` — list (or, as the
//!   table owner with `--apply`, delete and audit) the centroid and
//!   the memberships of every cluster with a sealed member, for claims sealed
//!   before the seal deleted them; it replaces their runs' labels first.
//! * `privatization clear-sealed-map-rows --reason TEXT` — the same for the
//!   stored labels of sealed claims' clusters and their graph membership rows.
//!
//! And an edge repair (backlog 9f9c96a2; see [`reciprocal_edges`]):
//!
//! * `retract-reciprocal-edges --relationship corroborates` — retract the
//!   earlier-to-later edge of every reciprocal claim pair (later paper, then
//!   later claim, then the larger id as a recorded tie), dry run by default,
//!   through the edge writer's retraction, with a manifest and an audit row;
//!   the pair's factor is re-keyed to the kept edge ([`factor_rekey`]);
//!   `reverse-reciprocal-edges` puts exactly those edges and keys back.
//!
//! And its twin for one direction (backlog 54ae8f50; see [`repeated_edges`]):
//!
//! * `retire-repeated-edges --relationship <name>...` — keep one in-force edge
//!   of each fact and retire the rows that repeat it, from a reviewed list; a
//!   row that says anything more is listed and left; `reverse-repeated-edges`
//!   puts exactly those edges back.
//!
//! And a paper repair (backlog 4ef74e83; see [`split_paper`]):
//!
//! * `split-paper --paper <id>` — split a placeholder-keyed paper that merged
//!   several works into one `urn:epigraph:doc:` paper per work (thesis
//!   subtrees grouped by a reviewed works file the dry run proposes from
//!   ingest provenance), re-pointing each work's `asserts` edges and ingest
//!   records with their markers kept; `reverse-split-paper` undoes it.
//!
//! And the belief factors older document ingests left out (see
//! [`document_factors`]):
//!
//! * `wire-document-factors --out <file>`: every claim-to-claim belief edge of
//!   an ingested paper that has no factor, what storing it would do to each
//!   claim's belief, and the edges left alone with the reason; read-only.
//!   `--apply` with the dry run's plan digest stores them in the ingest's own
//!   order, signed by each document's ingesting agent
//!   ([`document_factors_apply`]); `reverse-document-factors` retracts what a
//!   manifest's run stored.
//!
//! And report-only data-quality screens (backlog a784836c; see
//! [`hallucination_screen`]):
//!
//! * `hallucination-screen orphans --viewer <agent>` — the current claims
//!   with BetP above 0.8 and no in-force `corroborates` edge the viewer can
//!   read, as deterministic JSON keyed by the run date; one READ ONLY
//!   transaction, no writes.
//! * `hallucination-screen snowballs --viewer <agent>` — the `supports` chains
//!   of three or more current claims the viewer can read whose ignorance
//!   (plausibility minus belief) rises at every step; same output rules.
//! * `hallucination-screen contradictions --viewer <agent>` — the pairs of
//!   current claims of one paper that a `contradicts` or `refutes` edge joins
//!   and that are both believed; same output rules.
//!
//! And a duplicate paper row (backlog ab6aa8f4; see [`merge_papers`]):
//!
//! * `merge-papers --duplicate <id> --canonical <id>` — fold a second row of
//!   one document in one scope into its canonical row: every edge naming it
//!   re-pointed, its ingest records copied, the duplicate re-keyed to a
//!   retired key through 376's audited definer, with a manifest and an audit
//!   row; `reverse-merge-papers` undoes it.
//!
//! And two records of one author (backlog 34864fb5; see [`merge_authors`]):
//!
//! * `merge-authors --canonical <id> --duplicate <id> --reason CODE` — merge a
//!   group's author record into another through 476's audited definer.
//!
//! And the older public author nodes of a group's own documents (backlog
//! 34864fb5; see [`scope_authors`]):
//!
//! * `scope-authors --group <id>` — give the group the public author nodes that
//!   only its own rows name, keyed as its next ingest looks them up, and list
//!   the ones left public with the reason; `reverse-scope-authors` undoes it.
//!
//! And a paper's DOI, title and journal (backlog 75b37199, 0827d7c5; see
//! [`paper_correct`]):
//!
//! * `paper-correct --paper <id> [--doi D] [--title T] [--journal J] --reason R`
//!   — call migration 376's audited definers `epigraph_correct_paper_doi` and
//!   `epigraph_correct_paper_metadata`; the dry run calls them and rolls back.
//!
//! And the declared per-agent write scopes (migration 356, backlog 4331effc;
//! see [`agent_scopes`]):
//!
//! * `agent-scopes list --agent A` — the agent's declared scope rows beside
//!   its effective door grants (live memberships); read-only.
//! * `agent-scopes grant` / `revoke` / `seed --from-memberships` — through
//!   356's audited definers, dry run unless `--apply`, every apply writing a
//!   manifest; `seed` declares today's effective grants of every agent with
//!   an active OAuth client or a live operator link; `agent-scopes reverse
//!   --manifest F` undoes an applied run.
//! * `agent-scopes handover` — moves the scopes riding one role attachment to
//!   another agent's live attachment of the same role, through the same
//!   definers (backlog 88195c94).
//!
//! It follows the `retire_match_candidates` precedent: production graph writes
//! go through reviewed code, not ad-hoc SQL, and the operator runs it, never an
//! agent.
//!
//! # The connection is a maintenance DSN, named explicitly
//!
//! [`connect`] reads [`DSN_ENV`] and nothing else. It never falls back to
//! `DATABASE_URL` or `MAINTENANCE_DATABASE_URL`: an inherited application DSN
//! is exactly how a corpus-wide write ends up on a connection that RLS filters
//! to nothing and exits 0. Having connected, it REFUSES unless
//! `pg_has_role(session_user, 'epigraph_maintenance', 'MEMBER')` is true.
//! `session_user`, not `current_user`, because that is what
//! `epigraph_bypass()` reads.
//!
//! # Why the pool is built by `ScopedPool::connect_with_options`
//!
//! `crates/epigraph-db/tests/no_unmaintained_dsn.rs` keys on pool construction
//! spellings, and this module uses one it classifies as a maintenance
//! constructor rather than a bare `PgPool`. THAT LINT DOES NOT SCAN THIS FILE:
//! its `RUST_ROOTS` are `epigraph-cli/src/bin`, `epigraph-jobs/src`,
//! `epigraph-api/src/bin` and `epigraph-mcp/src/main.rs`, and library modules
//! of `epigraph-cli` are outside all four. What keeps this construction honest
//! is the privilege check below plus `tests/operator_reown.rs`'s DSN tests
//! (`it_never_falls_back_to_database_url`,
//! `a_non_maintenance_role_is_refused`), not the lint. The privilege check here
//! is stricter than `epigraph_db::assert_maintenance_privilege` (which is
//! conditioned on row security being active): it is unconditional.

pub mod admin_scopes;
pub mod agent_scopes;
pub mod approve_client;
pub mod arm;
pub mod author_orcid_report;
pub mod authority_scope;
pub mod backfill_markers;
pub mod backfill_snapshot_groups;
pub mod bind;
pub mod binding_client;
pub mod clear_belief_cache;
pub mod client_scope;
pub mod client_status;
pub mod confirmations;
pub mod custodian;
pub mod dcr_sweep;
mod declared;
pub mod default_group;
pub mod delete_frames;
pub mod document_factors;
pub mod document_factors_apply;
pub mod elevation;
pub mod evidence_edges;
pub mod evidence_strip;
pub mod factor_audit;
pub mod factor_rekey;
pub mod frame_belief_profile;
pub mod group_role;
pub mod hallucination_screen;
pub mod hash_agent_duplicates;
pub mod hide;
pub mod human;
pub mod legacy;
pub mod legacy_dedup_residue;
pub mod licence_text;
pub mod link;
pub mod manifest;
pub mod merge_authors;
pub mod merge_papers;
pub mod paper_correct;
pub mod passkey;
pub mod privatization;
pub mod reciprocal_edges;
pub mod regroup;
pub mod reown;
pub mod reown_linked;
pub mod reown_oauth_clients;
pub mod reown_seed;
pub mod reown_workflows;
pub mod repeated_edges;
pub mod resolutions;
pub mod restrict;
pub mod retire_link;
pub mod retirement_drift;
pub mod retype_agents;
pub mod reverse;
pub mod role_agent;
pub mod role_restore;
pub mod scope_authors;
pub mod split_paper;
pub mod split_plans;
pub mod system_agent;
pub mod tables;
pub mod team_authority_reader;
pub mod team_group;
pub mod type_retirements;
pub mod withdraw_claims;
pub mod workflow_edges;
pub mod workflow_submitter;
pub mod write_scopes;

use anyhow::{anyhow, bail, Context};
use sqlx::PgConnection;
use std::path::Path;
use uuid::Uuid;

/// The environment variable that carries this tool's maintenance DSN.
///
/// Its own name, on purpose: nothing else in the tree reads it, so an
/// environment that merely inherited an application or maintenance DSN from a
/// sibling job cannot point this tool at a database by accident.
pub const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

/// The world group: public, owned by no one.
pub const WORLD: Uuid = Uuid::nil();

/// THE OWNER RULE `reown-claims` and `hide-evidence` share: a claim a linked
/// author wrote is the operator's to take (re-own, or hide evidence of) only
/// while it is owned by the world group or by that author's OWN personal group.
/// A claim some THIRD group owns is that group's, and taking its rows away is
/// not an operator tool's call (`reown::classify` holds it as
/// `OwnerNotEligible`, `hide::scope` as HELD). One function so the two tools
/// cannot drift apart again (stage-3 review found `hide-evidence` admitting a
/// third-group claim that `reown-claims` held).
#[must_use]
pub fn owner_is_takeable(owner: Uuid, author_personal_group: Option<Uuid>) -> bool {
    owner == WORLD || Some(owner) == author_personal_group
}

/// Migration 074's seed group (`00000000-0000-0000-0000-00000000dead`).
pub const SEED: Uuid = Uuid::from_u128(0xdead);

/// A maintenance pool, held for the life of the process.
pub struct OperatorDb {
    scoped: epigraph_db::ScopedPool,
    /// `session_user` as the server reported it at connect time.
    pub session_user: String,
}

impl OperatorDb {
    /// The pool every statement runs on.
    #[must_use]
    pub const fn pool(&self) -> &sqlx::PgPool {
        self.scoped.inner()
    }

    /// One connection of this pool with its bypass viewer, as one
    /// [`epigraph_db::MaintenanceSession`]: for a verb that needs a viewer
    /// (`custodial-supersede` stores its successor's embedding through one).
    ///
    /// # Errors
    /// The connection cannot be acquired.
    pub async fn session(
        &self,
        reason: epigraph_db::visibility::SystemReason,
    ) -> anyhow::Result<epigraph_db::MaintenanceSession<'_>> {
        Ok(self.scoped.maintenance_session(reason).await?)
    }
}

/// Connect on [`DSN_ENV`] and refuse a non-maintenance role.
///
/// # Errors
/// [`DSN_ENV`] unset or empty; the connection fails; or `session_user` is not a
/// member of `epigraph_maintenance`.
pub async fn connect() -> anyhow::Result<OperatorDb> {
    let url = std::env::var(DSN_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "{DSN_ENV} is not set. epigraph-operator writes ownership across the corpus and \
                 needs an explicit maintenance DSN in that variable. It never falls back to \
                 DATABASE_URL or MAINTENANCE_DATABASE_URL."
            )
        })?;
    let scoped = epigraph_db::ScopedPool::connect_with_options(
        &url,
        epigraph_db::SessionGucMode::Session,
        epigraph_db::ScopedPoolOptions {
            max_connections: 2,
            ..Default::default()
        },
    )
    .await
    .map_err(|e| anyhow!("connecting on {DSN_ENV}: {e}"))?;
    let mut conn = scoped.inner().acquire().await?;
    let session_user = refuse_non_maintenance(&mut conn).await?;
    drop(conn);
    // Vetted as a maintenance login above, so the whole pool is attached as
    // the maintenance pool: `ScopedPool::unscoped_for_maintenance` never falls
    // back to an unattached pool (backlog e27ad9b6).
    let maintenance = scoped.inner().clone();
    Ok(OperatorDb {
        scoped: scoped.with_maintenance_pool(maintenance),
        session_user,
    })
}

/// Refuse unless `session_user` is a member of `epigraph_maintenance`.
///
/// Returns the session user's name.
///
/// # Errors
/// The role is not a member, the role `epigraph_maintenance` does not exist, or
/// the query fails.
pub async fn refuse_non_maintenance(conn: &mut PgConnection) -> anyhow::Result<String> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance')",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !exists {
        bail!(
            "role epigraph_maintenance does not exist on this cluster; refusing. \
             epigraph-operator runs only as a member of that role."
        );
    }
    let (user, member): (String, bool) = sqlx::query_as(
        "SELECT session_user::text, pg_has_role(session_user, 'epigraph_maintenance', 'MEMBER')",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !member {
        bail!(
            "session_user {user} is not a member of epigraph_maintenance; refusing. \
             {DSN_ENV} must name a maintenance login. On an application role every read here \
             is filtered by row security and every write matches nothing."
        );
    }
    Ok(user)
}

/// What the follow-ups of a run's batches left to the maintenance replay.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct BeliefsLeft {
    /// Claims to go on from: some beliefs downstream of them are not refolded.
    pub claims: usize,
    /// Batches of which every belief is refolded, and that the replay looks at once
    /// more because clients were writing meanwhile.
    pub second_looks: usize,
}

impl BeliefsLeft {
    fn add(&mut self, more: Self) {
        self.claims += more.claims;
        self.second_looks += more.second_looks;
    }

    /// The lines of a run's `RESULT`, if anything was left.
    fn write(self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        if self.claims > 0 {
            let n = self.claims;
            writeln!(
                out,
                "  beliefs left to the maintenance replay: {n} claim(s) to go on from"
            )?;
        }
        if self.second_looks > 0 {
            writeln!(
                out,
                "  beliefs refolded, second look by the maintenance replay open: {} batch(es)",
                self.second_looks
            )?;
        }
        Ok(())
    }
}

/// Say, once per command, that the database has no migration 555: the acts then do
/// not derive anew what other acts have yet to follow up.
async fn say_without_555(
    conn: &mut PgConnection,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    if !epigraph_db::repos::admin_cascade::unfollowed_feeders_defined(&mut *conn).await? {
        writeln!(
            out,
            "NOTE\twithout-555\tmigration 555 is not applied: a link from a claim that another \
             act has yet to follow up is not derived anew here, but when that act is followed up"
        )?;
    }
    Ok(())
}

/// Refold what a batch of `restrict-claims`, `regroup-claims` or their reversal
/// left to refold (`epigraph_engine::admin_cascade::follow_operator_move`). Call
/// it once the batch has committed. A `BELIEFS` line follows each part. What cannot
/// be finished now is the maintenance replay's: `BELIEFS-LEFT` says that claims are
/// left, `BELIEFS-CHECK` that all are refolded and only a second look is open. The
/// run goes on.
///
/// # Errors
/// The output cannot be written, or what is left cannot be read.
async fn follow_beliefs(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    batch: epigraph_engine::visibility_act::OperatorMoved,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<BeliefsLeft> {
    use epigraph_engine::admin_cascade::{follow_operator_move, CascadeState};
    let mut left = BeliefsLeft::default();
    let Some(event) = batch.event else {
        return Ok(left);
    };
    writeln!(
        out,
        "BELIEFS\t{event}\trefolding what {} claim(s) of the batch feed",
        batch.to_refold
    )?;
    let mut written = Ok(());
    let done = follow_operator_move(conn, viewer, event, |so_far, more| {
        if written.is_ok() {
            written = writeln!(
                out,
                "BELIEFS\t{event}\t{} refolded, {more} claim(s) to go on from",
                so_far.recomputed.len()
            );
        }
    })
    .await;
    written?;
    if done.status == CascadeState::Applied {
        return Ok(left);
    }
    let why = done.reason.as_deref().unwrap_or("no reason given");
    let progress = epigraph_db::repos::admin_cascade::widening_progress(&mut *conn, event).await?;
    if progress.as_ref().is_some_and(|p| p.round > 0) {
        left.second_looks = 1;
        writeln!(
            out,
            "BELIEFS-CHECK\t{event}\tall refolded; the maintenance replay looks once more: {why}"
        )?;
        return Ok(left);
    }
    // Before the first part has committed, the batch's own claims are.
    left.claims = progress.map_or(0, |p| p.next.len());
    if left.claims == 0 {
        left.claims = batch.to_refold.max(1);
    }
    writeln!(
        out,
        "BELIEFS-LEFT\t{event}\t{} claim(s) to go on from, to the maintenance replay: {why}",
        left.claims
    )?;
    Ok(left)
}

/// One UUID per line; blank lines and `#` comments ignored; duplicates dropped
/// with order kept.
///
/// # Errors
/// The file cannot be read, or a line is not a UUID.
pub fn read_ids_file(path: &Path) -> anyhow::Result<Vec<Uuid>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let id = Uuid::parse_str(line)
            .with_context(|| format!("{}:{}: not a UUID: {line:?}", path.display(), n + 1))?;
        if seen.insert(id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// The operator's personal group, refusing anything that is not one the
/// operator itself created.
///
/// The same test `epigraph_operator_actor` and the two link functions apply
/// (migration 107 section 3): a group carrying the operator's `did_key` that
/// someone else created is a squat, not the operator's group.
///
/// # Errors
/// No such group, or the group is not `kind = 'personal'` created by the
/// operator.
pub async fn operator_group(conn: &mut PgConnection, operator: Uuid) -> anyhow::Result<Uuid> {
    let row: Option<(Uuid, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, kind::text, created_by_agent_id FROM groups \
          WHERE did_key = 'did:epigraph:personal:' || $1::text",
    )
    .bind(operator)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, kind, creator)) = row else {
        bail!(
            "operator {operator} has no personal group (did:epigraph:personal:{operator}); \
             link an agent to it first, which creates it"
        );
    };
    if kind != "personal" || creator != Some(operator) {
        bail!(
            "the group {id} carrying did:epigraph:personal:{operator} is kind={kind} created by \
             {creator:?}, not a personal group created by the operator; refusing to use it as \
             the target"
        );
    }
    Ok(id)
}

/// The author's OWN personal group, by the same creator test, if it has one.
///
/// # Errors
/// The query fails.
pub async fn authors_personal_group(
    conn: &mut PgConnection,
    author: Uuid,
) -> anyhow::Result<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM groups \
          WHERE did_key = 'did:epigraph:personal:' || $1::text \
            AND kind = 'personal' AND created_by_agent_id = $1",
    )
    .bind(author)
    .fetch_optional(&mut *conn)
    .await?)
}

/// The operator an agent's `operator_links` row names, retired or not.
///
/// Read through `epigraph_operator_of_author`, the same definer read the
/// ownership gate's TARGET side uses, so this tool and the gate cannot disagree
/// about who owns an author's claims.
///
/// # Errors
/// The query fails.
pub async fn operator_of_author(
    conn: &mut PgConnection,
    agent: Uuid,
) -> anyhow::Result<Option<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT operator_id FROM public.epigraph_operator_of_author($1)")
            .bind(agent)
            .fetch_optional(&mut *conn)
            .await?,
    )
}

/// Create a file a run writes about its rows (a manifest): new, and readable
/// by its owner only, whatever the umask. It names rows, and may carry titles,
/// that other users of the host may not read in the graph.
///
/// # Errors
/// The file exists or cannot be created.
pub(crate) fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
