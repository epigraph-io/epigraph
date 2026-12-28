//! Read authority for one principal, for one request.
//!
//! This module defines [`Viewer`], the value every tenancy-aware read will take
//! (PR-06 threads it through the repo layer; PR-07 threads it through the HTTP
//! layer). PR-03 lands the type, its two shapes, and the one constructor that a
//! request path can reach — [`Viewer::resolve`].
//!
//! # Invariants, enforced by construction
//!
//! * **There is no anonymous shape.** A caller without an `agents.id` gets no
//!   viewer of its own: the 401 happens in the extractor
//!   (`epigraph_api::middleware::bearer::ViewerExtractor`). A third
//!   "matches nothing" shape was considered and rejected: it is invisible to a
//!   test strategy written as *"assert a stranger CANNOT read"*, so an
//!   over-restricting viewer would pass every adversarial test while producing
//!   silent, permanent empty result sets.
//!
//!   The guest read surface (backlog `1deb9dbf`) is not a shape either.
//!   [`Viewer::public_only`] is an ordinary `Scoped` viewer over the nil
//!   principal with EMPTY read and write sets, so it reads the
//!   `visibility = 'public'` rows and nothing else, and it writes nothing. It
//!   is strictly narrower than what [`Viewer::resolve`] answers for a
//!   signed-in principal that has joined nothing, because `resolve` always
//!   adds that principal's personal group. It carries no authority any
//!   signed-in stranger does not already hold. It is, though, an amendment to
//!   D3: the guest routes serve these public rows to a caller with no
//!   credential, which D3 had ruled out (`docs/tenancy.md`). Those routes stay
//!   off until an operator switches them on (`EPIGRAPH_GUEST_READS`).
//! * **No `Default`, no `From<Option<Uuid>>`, no `From<&AuthContext>`, no
//!   zero-argument `unrestricted()`.** Every one of those is a way to
//!   materialise read authority out of nothing at a call site that looks
//!   innocent. `crates/epigraph-db/tests/no_anonymous_viewer.rs` fails the
//!   build if any of them reappears in this file.
//! * **The only shape that reads past the principal's groups WITHOUT the
//!   database's say-so requires a [`MaintenanceLease`]**, which
//!   only the maintenance-pool accessor can mint (`ScopedPool`, PR-04). This is
//!   not ceremony: once RLS is FORCEd, a `Bypass` viewer emits no SQL predicate
//!   but the database policy still filters, so `Viewer::system(..)` on an
//!   ordinary `epigraph_app` connection returns **zero** rows, not all rows.
//!   The lease makes "unrestricted viewer" and "maintenance connection"
//!   inseparable at the type level.
//! * **The elevated shape is reachable only through the database.** An
//!   elevated viewer (elevation plan EL-6; operator ruling D2) is built ONLY by
//!   [`Viewer::resolve_elevated`], and only after migration 125's
//!   principal-bound `epigraph_elevation_live` answered with a live session for
//!   this principal and family. It renders the always-true READ fragment, but
//!   on an application connection: the rows it may read past its own groups
//!   are whatever the row policies admit for `epigraph_is_elevated()`, which
//!   re-checks the session on every statement. It never writes (the pool
//!   refuses `begin_as`), and a detached copy of it is an ordinary scoped
//!   viewer.
//!
//! # The splice mechanism (PR-06)
//!
//! [`Viewer::predicate_fragment`] landed in PR-04, alongside the tenancy columns
//! it references (`claims.visibility`, `claims.owner_group_id`, migration 062).
//! It is a *template*: `{alias}` and `$V` are placeholders, and PR-04 shipped no
//! way to fill them in. PR-06 adds that way, and makes it the only one.
//!
//! A repo-layer read now writes its marker into the SQL text itself —
//!
//! ```sql
//! WHERE c.is_current = true /* {VISIBILITY:c} */
//! ```
//!
//! — and wraps the literal in [`Viewer::splice`], which replaces every marker
//! with [`Viewer::render_predicate`]'s output at a caller-chosen bind index.
//! Three properties make this safer than hand-substitution at each site:
//!
//! * `splice` **panics** when the literal contains no marker. A read that was
//!   converted to take a `&Viewer` but never had its marker inserted is exactly
//!   the fail-open this PR exists to prevent, and a required parameter that is
//!   silently ignored is invisible in review. The panic is a programming-error
//!   panic on a `&'static str` the developer just wrote, not a runtime path.
//! * Every marker in one statement resolves to the **same** bind index, asserted
//!   inside `splice`. Two CTEs over `claims` in one query (see
//!   `ClaimRepository::search_hybrid_scoped_since`) must both filter, and both
//!   read the same `$V`.
//! * [`VISIBILITY_MARKER_PREFIX`] and [`EDGE_VISIBILITY_MARKER_PREFIX`] are the
//!   only two spellings of the marker, shared with
//!   `crates/epigraph-db/tests/visibility_lint.rs`, so the lint and the repo
//!   layer cannot drift apart.
//!
//! # Two markers, because an alias is a substitution and not a dispatch key
//! (PR-13)
//!
//! `splice` reads the alias out of the marker and hands it to
//! [`Viewer::render_predicate`] as *text*. Nothing in that chain knows which
//! TABLE an alias names, and the aliases genuinely collide:
//! `repos/atlas_leaf.rs::read_leaf_rows` writes `FROM edges e`, while
//! `repos/evidence.rs::provided_for_claim_as_of` writes
//! `FROM evidence e JOIN edges ed` — `e` is `edges` in one statement and
//! `evidence` in the other. So the `edges` fragment cannot be selected by
//! alias; it needs its own marker:
//!
//! ```sql
//! WHERE e.valid_to IS NULL /* {EDGE_VISIBILITY:e} */
//! ```
//!
//! Both spellings resolve to the SAME bind index (one `$V` per statement), both
//! are accepted by `splice`'s missing-marker assertion, and
//! `visibility_lint.rs::every_spliced_statement_carries_the_canonical_marker_spelling`
//! accepts either — but still rejects a `.splice(` body carrying neither.
//! The two prefixes are disjoint strings (`/* {EDGE_VISIBILITY:` does not
//! contain `/* {VISIBILITY:`), so the two substitution passes inside `splice`
//! are order-independent.
//!
//! `sqlx::query!` cannot be spliced — the macro needs a compile-time literal of
//! fixed arity, and the two shapes differ in bind count. The four macro read
//! sites in `repos/claim.rs` instead carry the static three-bind form
//! `AND ($N::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($M::uuid[]))`,
//! bound from [`Viewer::bypass_bind`] and [`Viewer::group_bind`]. That is the
//! form `AgentRepository::get_public_profile` already uses (PR-04), and
//! `visibility_lint.rs` accepts both spellings.
//!
//! # What is deliberately NOT here yet
//!
//! Nothing on the fragment side. PR-13 landed
//! [`Viewer::edge_predicate_fragment`] together with migration 072, which
//! creates the `edges.co_owner_group_id` it names — the ordering this note used
//! to enforce, because a fragment naming a column that does not exist is
//! compile-time-clean and runtime-fatal.
//!
//! What remained open was *coverage*, not capability: `edges` traversals that
//! never carried a predicate at all. Backlog batch B08 added one to those in
//! `crates/epigraph-db` that finding `F-edges-unfiltered` named — the five node
//! projections in `repos/graph_view.rs` (`expand_cluster_nodes`,
//! `neighborhood_*`, `compound_neighbors`), `repos/claim.rs`'s
//! `rag_hybrid_context.edge_count` and `repos/claim.rs::semantic_graph_neighbors`
//! — each with the placement reasoning `repos/graph_view.rs`'s module doc
//! records. The MCP tool layer's batched recall context
//! (`epigraph-mcp/src/tools/recall.rs::fetch_batched_context`) gained the static
//! three-bind form of the same edge predicate in that batch.
//!
//! PR-13 converted the reads that ALREADY carried a predicate and did not ADD
//! one anywhere, because a never-filtered statement needs its own
//! JOIN-vs-WHERE placement reasoning — in a `LEFT JOIN ... ON` used for
//! suppression, adding a filter is itself the fail-open — rather than a
//! fragment swap.

use crate::errors::DbError;
use crate::pool::ScopedPool;
use crate::repos::{ElevationCeremony, GroupMembershipRepository};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// The one spelling of the in-SQL visibility marker.
///
/// A repo-layer read writes `/* {VISIBILITY:<alias>} */` into its SQL text and
/// [`Viewer::splice`] replaces it. `crates/epigraph-db/tests/visibility_lint.rs`
/// matches on this same constant, so the lint and the repo layer cannot drift
/// to two different spellings of "this query is filtered".
pub const VISIBILITY_MARKER_PREFIX: &str = "/* {VISIBILITY:";

/// The `edges` spelling of the in-SQL visibility marker (PR-13).
///
/// `/* {EDGE_VISIBILITY:<alias>} */` splices
/// [`Viewer::edge_predicate_fragment`] — the co-ownership INTERSECTION — rather
/// than [`Viewer::predicate_fragment`]. It exists because the marker's alias is
/// a text substitution, not a dispatch key: `e` names `edges` in
/// `repos/atlas_leaf.rs` and `evidence` in `repos/evidence.rs`, so which
/// fragment a marker wants cannot be inferred from the alias. See the module
/// docs.
///
/// Deliberately NOT a substring of [`VISIBILITY_MARKER_PREFIX`] and deliberately
/// not containing it, so the two substitution passes cannot capture each
/// other's markers.
pub const EDGE_VISIBILITY_MARKER_PREFIX: &str = "/* {EDGE_VISIBILITY:";

/// The WRITE-side spelling of the in-SQL tenancy marker (PR-16, delivered as 16b).
///
/// `/* {WRITABLE:<alias>} */` splices [`Viewer::writable_fragment`] — the
/// **writable** group subset, bound from [`Viewer::writable_bind`] — into the
/// `WHERE` clause of an `UPDATE` or `DELETE`, and is substituted by
/// [`Viewer::splice_write`] rather than by [`Viewer::splice`].
///
/// # Why a third spelling rather than a flag on the existing one
///
/// The two predicates bind DIFFERENT arrays. A read binds
/// [`Viewer::group_bind`] (every group the principal is a member of); a write
/// binds [`Viewer::writable_bind`] (the `admin`/`writer` subset). The bind-arity
/// invariant that makes the read mechanism safe — every marker in one statement
/// resolves to ONE bind index — is only sound while all the markers in that
/// statement want the SAME array. Mixing the spellings in one statement would
/// silently authorize a write with a read's group set, which is the single
/// likeliest way to build a write gate that is really a read gate; so
/// [`Viewer::splice_write`] refuses a statement carrying both rather than
/// growing a second bind index.
///
/// Deliberately not a substring of, and not containing, either read prefix.
pub const WRITABLE_MARKER_PREFIX: &str = "/* {WRITABLE:";

/// The closing half of the marker, split out so the two halves are never
/// written as separate literals at a call site. Shared by all three spellings.
const VISIBILITY_MARKER_SUFFIX: &str = "} */";

/// Read authority for one principal, for one request.
///
/// See the [module documentation](self) for the invariants this type enforces.
///
/// # Deliberately NOT `Clone`
///
/// A blanket `Clone` made an owned `Viewer` derivable from any `&Viewer`, and
/// method resolution on a `&Viewer` receiver picks `Viewer::clone` rather than
/// the `&T: Clone` impl. That is how an unrestricted viewer could be lifted out
/// of the [`crate::MaintenanceSession`] that owns its privileged connection and
/// outlive it — the residual
/// `D-PR17-maintenance-lease-coupling-is-a-convention` named rather than fixed.
///
/// Dropping the derive removes the whole family at once: there is no total
/// function from `&Viewer` to `Viewer`. The one duplication callers legitimately
/// need — an owned copy of a REQUEST's own read authority, for a task that
/// outlives the request — is [`Viewer::detach_scoped`], which is partial and
/// cannot return an unrestricted viewer whatever it is given.
#[derive(Debug)]
pub struct Viewer {
    shape: ViewerShape,
}

/// The three — and only three — shapes a [`Viewer`] can take.
///
/// Private on purpose: adding a shape must be a change to this file, which is
/// the file `no_anonymous_viewer.rs` watches (it counts the variants, and the
/// places that build the elevated one).
///
/// NOT `Clone`, for the same reason [`Viewer`] is not. The derive was dead once
/// `Viewer` lost its own — nothing in this crate calls `shape.clone()` — and
/// while `ViewerShape` is private, `self.shape` IS in scope everywhere inside
/// `epigraph-db`, which is where every bypass-handling repo lives. A `Clone`
/// here would leave `Viewer { shape: v.shape.clone() }` as a two-token total
/// function from `&Viewer` to `Viewer` for exactly those files, and the
/// `compile_fail` doctest that pins the guarantee links this crate externally
/// and structurally cannot see it. The type doc on [`Viewer`] states that
/// guarantee without qualification; dropping this derive is what makes it true
/// without one.
#[derive(Debug)]
enum ViewerShape {
    /// An authenticated `agents.id` plus its live group set.
    ///
    /// `group_ids` is the set of `group_memberships.group_id` rows for the
    /// principal with `revoked_at IS NULL`. Today it can legitimately be empty
    /// for a principal that has joined nothing, and an empty group set is a
    /// *correct* answer, not an error.
    ///
    /// Plan §4.3 requires that it ALWAYS contain the principal's personal
    /// group. As of PR-04 it does, for every principal minted through
    /// `epigraph-api`'s `oauth/token.rs`: `AgentRepository::ensure_personal_group`
    /// (shipped in PR-02, `repos/agent.rs`) writes the principal its own
    /// `kind = 'personal'` group plus a live `role = 'admin'` membership in it,
    /// and `resolve` reads that membership like any other. No special-casing is
    /// needed here, and none should be added: the union is a *provisioning*
    /// property, not a query property.
    ///
    /// The invariant is silent when it fails, which is why
    /// `no_anonymous_viewer.rs::resolve_unions_in_the_principals_personal_group`
    /// pins it: a principal provisioned without a personal group produces a
    /// `Scoped` viewer that reads only `visibility = 'public'` forever, and the
    /// symptom looks like "the corpus is empty for new users" rather than like a
    /// bug in `resolve`.
    ///
    /// An agent inserted straight into `agents` by a fixture or a CLI bin has no
    /// personal group and therefore no membership — that is a correct, empty
    /// `Scoped` viewer, not an error.
    ///
    /// `writable` is the subset whose role is `admin` or `writer`.
    Scoped {
        principal: Uuid,
        group_ids: Vec<Uuid>,
        writable: Vec<Uuid>,
    },
    /// UNRESTRICTED. Background jobs and CLI bins only, **on a maintenance
    /// connection**. Unconstructible without a [`MaintenanceLease`].
    Bypass { reason: SystemReason },
    /// A `Scoped` principal inside a LIVE elevation session (elevation plan
    /// EL-6, operator ruling D2): a human holding a live assignment of an
    /// elevating role, who confirmed a passkey ceremony for this refresh
    /// family. Built ONLY by [`Viewer::resolve_elevated`], after the database
    /// answered for the session.
    ///
    /// It READS with the always-true fragment (as `Bypass` does), but on an
    /// application connection stamped with the principal's OWN groups and the
    /// session pair, so what it actually reads is what the row policies admit
    /// for `epigraph_is_elevated()`. It WRITES nothing: the pool refuses to
    /// begin a transaction for it, and its write fragment stays the scoped one.
    Elevated {
        principal: Uuid,
        group_ids: Vec<Uuid>,
        writable: Vec<Uuid>,
        elevation: Elevation,
    },
}

/// A live elevation session, as the database answered for it
/// (`epigraph_elevation_live`, migration 125) when the viewer was resolved.
///
/// Not authority on its own: there is no constructor from it to a [`Viewer`]
/// (`#[non_exhaustive]` keeps other crates from building one at all), and the
/// database re-checks the session on every statement through
/// `epigraph_is_elevated()`. It is what the request path reports (the session,
/// its family and expiry), and what the pool stamps as `epigraph.elevation_id`
/// / `epigraph.family_id`: the SESSION id the database returned, never the
/// token's claim, which is absent in connector mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Elevation {
    /// The elevation session (`elevation_sessions.id`).
    pub session_id: Uuid,
    /// The refresh family it is bound to.
    pub family_id: Uuid,
    /// The live role assignment that justified it.
    pub assignment_id: Uuid,
    /// `true` for a connector-mode session (MCP `sudo`), found by family alone.
    pub connector: bool,
    /// When it stops, at the latest.
    pub expires_at: DateTime<Utc>,
}

/// The closed set of legitimate reasons to hold an unrestricted [`Viewer`].
///
/// A `&'static str` reason would make the ratchet a grep over source text,
/// defeated by `concat!`, a `const REASON`, or a macro. A closed enum makes the
/// ratchet `SystemReason::ALL.len()`, makes "add a bypass" a visible enum diff
/// in review, and makes the exhaustiveness check a `match` the compiler
/// enforces.
///
/// `#[non_exhaustive]` prevents downstream crates from matching without a
/// wildcard arm, so adding a variant here is not a breaking change for them —
/// but it *is* a change that `viewer_ratchet.rs` (PR-04) will refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SystemReason {
    /// Backfilling `claims.embedding` for rows that have none.
    EmbeddingBackfill,
    /// Recomputing belief/truth aggregates across the corpus.
    BeliefRecomputation,
    /// The semantic-duplicate sweep.
    DedupSweep,
    /// Corpus-wide theme clustering.
    ThemeClustering,
    /// One-shot backfill of the tenancy columns themselves.
    TenancyBackfill,
    /// Selecting candidates for privatization. Selection must be unfiltered to
    /// be correct — a filtered selection would silently skip the rows it is
    /// supposed to find.
    PrivatizationSelection,
    /// Applying a privatization decision, on the maintenance pool.
    PrivatizationApply,
    /// Re-sealing content under a rotated group key epoch.
    PrivatizationReseal,
    /// The schema-contract test suite.
    SchemaContractTest,
    /// The RLS canary: a probe that asserts the policy is actually filtering.
    RlsCanaryProbe,
}

impl SystemReason {
    /// Every variant, in declaration order.
    ///
    /// Kept in sync with the enum by the exhaustive `match` in
    /// `crates/epigraph-db/tests/no_anonymous_viewer.rs`: adding a variant
    /// without extending `ALL` fails to compile there.
    pub const ALL: &'static [SystemReason] = &[
        SystemReason::EmbeddingBackfill,
        SystemReason::BeliefRecomputation,
        SystemReason::DedupSweep,
        SystemReason::ThemeClustering,
        SystemReason::TenancyBackfill,
        SystemReason::PrivatizationSelection,
        SystemReason::PrivatizationApply,
        SystemReason::PrivatizationReseal,
        SystemReason::SchemaContractTest,
        SystemReason::RlsCanaryProbe,
    ];

    /// A stable, lowercase label for logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            SystemReason::EmbeddingBackfill => "embedding_backfill",
            SystemReason::BeliefRecomputation => "belief_recomputation",
            SystemReason::DedupSweep => "dedup_sweep",
            SystemReason::ThemeClustering => "theme_clustering",
            SystemReason::TenancyBackfill => "tenancy_backfill",
            SystemReason::PrivatizationSelection => "privatization_selection",
            SystemReason::PrivatizationApply => "privatization_apply",
            SystemReason::PrivatizationReseal => "privatization_reseal",
            SystemReason::SchemaContractTest => "schema_contract_test",
            SystemReason::RlsCanaryProbe => "rls_canary_probe",
        }
    }
}

/// Proof that the caller holds a maintenance-role connection.
///
/// Minted ONLY by `ScopedPool::unscoped_for_maintenance` (PR-04). Not `Clone`,
/// not `Copy`, and its single field is private, so no code outside
/// `epigraph-db` can construct one — which is the whole mechanism behind
/// [`Viewer::system`].
///
/// It OWNS the unrestricted viewer, built with it under the reason the
/// connection was asked for, and [`Viewer::system`] only lends it: the viewer
/// cannot outlive the lease (backlog `3e1402ad`).
pub struct MaintenanceLease {
    viewer: Viewer,
}

impl MaintenanceLease {
    /// Mint a lease. Crate-private: [`crate::pool::ScopedPool::unscoped_for_maintenance`]
    /// is the only caller, and it mints one only after handing out a connection
    /// on the maintenance role.
    pub(crate) const fn new(reason: SystemReason) -> Self {
        MaintenanceLease {
            viewer: Viewer {
                shape: ViewerShape::Bypass { reason },
            },
        }
    }
}

impl std::fmt::Debug for MaintenanceLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MaintenanceLease")
    }
}

impl Viewer {
    /// The constructor for a request path. [`Self::resolve_conn`] is this body on a
    /// borrowed connection, for a caller that stamps its own transaction.
    ///
    /// One round trip:
    ///
    /// ```sql
    /// SELECT group_id, role FROM group_memberships
    ///  WHERE agent_id = $1 AND revoked_at IS NULL
    /// ```
    ///
    /// served index-only by `idx_group_memberships_agent_live`
    /// (`migrations/060_group_tenancy_tables.sql:268`), whose in-file comment
    /// already names this as the hot path.
    ///
    /// The SQL itself lives in
    /// [`GroupMembershipRepository::list_live_for_agent`] — CLAUDE.md requires
    /// all SQL to live under `crates/epigraph-db/src/repos/`, and this function
    /// deliberately contains none.
    ///
    /// An empty membership set is not an error: it yields a `Scoped` viewer
    /// over zero groups, which can still read public rows.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the membership query fails.
    #[allow(clippy::missing_panics_doc)]
    pub async fn resolve(pool: &PgPool, principal: Uuid) -> Result<Self, DbError> {
        let mut conn = pool.acquire().await?;
        Self::resolve_conn(&mut conn, principal).await
    }

    /// [`Self::resolve`] over a borrowed connection; `resolve` is this on a
    /// connection of its pool. For a caller that must read the principal's
    /// groups on the transaction it is about to stamp
    /// ([`crate::stamp_transaction_as`]).
    ///
    /// # Inside a transaction, run it in a savepoint and roll that back
    ///
    /// Whatever this returns. Outside a transaction each read is its own, and
    /// leaves nothing behind. Inside one, both reads leave traces the caller
    /// must not keep:
    ///
    /// * each stamps `principal` as the session principal, transaction-locally,
    ///   to be answered by its definer (migrations 236, 346). Kept, that names
    ///   the principal for every later write, even where this failed;
    /// * a database without migration 234 answers `Ok` with the principal's own
    ///   groups, after an error that aborted the transaction.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the membership query fails.
    pub async fn resolve_conn(conn: &mut PgConnection, principal: Uuid) -> Result<Self, DbError> {
        let memberships =
            GroupMembershipRepository::list_live_for_agent(&mut *conn, principal).await?;

        let mut group_ids: Vec<Uuid> = Vec::with_capacity(memberships.len());
        let mut writable: Vec<Uuid> = Vec::new();
        for (group_id, role) in memberships {
            // `admin` and `writer` are the two write-capable roles in
            // `group_memberships_role_check` (migration 060:245). `reader` is
            // the third and only other legal value; anything else is a row that
            // should not exist, and we treat it as read-only.
            if matches!(role.as_str(), "admin" | "writer") {
                writable.push(group_id);
            }
            group_ids.push(group_id);
        }
        // Migration 234 (owner decision 2026-11-21, the read counterpart of
        // D-V3): an operated agent also READS the teams its live human reads.
        // READ set only: a team write still goes through
        // `epigraph_writable_teams` and `with_team_write_grant`.
        group_ids.extend(
            GroupMembershipRepository::list_operator_readable_teams(&mut *conn, principal).await?,
        );
        group_ids.sort_unstable();
        group_ids.dedup();
        writable.sort_unstable();
        writable.dedup();

        Ok(Viewer {
            shape: ViewerShape::Scoped {
                principal,
                group_ids,
                writable,
            },
        })
    }

    /// The public-only viewer that the guest read surface uses (backlog
    /// `1deb9dbf`): a `Scoped` viewer over the nil principal with no groups and
    /// no writable groups.
    ///
    /// It is the narrowest viewer that can read anything. Its read fragment
    /// admits `visibility = 'public'` rows only (an empty `$V` matches no
    /// `owner_group_id`), and the pool stamps empty `epigraph.group_ids` and
    /// `epigraph.writable_group_ids` for it, so the row policies of migration
    /// 077 admit the same public rows. Its write fragment matches nothing. It
    /// is strictly narrower than what [`Self::resolve`] answers for a
    /// principal with no live membership: `resolve` always unions in the
    /// principal's personal group (`tests/no_anonymous_viewer.rs::
    /// resolve_unions_in_the_principals_personal_group`), and this viewer has
    /// no group at all.
    ///
    /// The nil principal names no agent: no `agents` row has that id, and the
    /// nil uuid elsewhere is a GROUP id (the world group), never a principal.
    /// So a policy or ownership check keyed on `epigraph.principal_id` (the
    /// GUC the pool stamps and `epigraph_principal_id()` reads) matches no row
    /// for this viewer.
    ///
    /// This is not the banned anonymous shape. That shape "matched nothing",
    /// which no adversarial test can tell from a correct answer. This one
    /// matches the public corpus, which the guest tests check in both
    /// directions: a public row is served, and a group-private row is absent.
    ///
    /// Call sites are pinned: `epigraph-api`'s `tests/guest_public_reads.rs`
    /// fails when this constructor is called outside the guest route module and
    /// the one lookup it names.
    #[must_use]
    pub fn public_only() -> Self {
        Viewer {
            shape: ViewerShape::Scoped {
                principal: Uuid::nil(),
                group_ids: Vec::new(),
                writable: Vec::new(),
            },
        }
    }

    /// Resolve `principal`'s viewer, ELEVATED when the database says so.
    ///
    /// First the ordinary [`Self::resolve`]. Then, on a connection of `scoped`
    /// stamped with that scoped viewer, migration 125's principal-bound
    /// `epigraph_elevation_live(elv, family)`: a session of THIS principal on
    /// THIS family, un-ended, unexpired, whose elevating assignment is still
    /// the live one. `elv` is the token's elevation claim (grant mode); `None`
    /// asks for a connector-mode session on the family. Live: an elevated
    /// viewer carrying the session the database returned. Not live: the scoped
    /// viewer, and the request proceeds unelevated.
    ///
    /// **Nothing elevates before the per-access recorder.** 125's gate
    /// (`epigraph_elevated_access_ready()`) ships false and 127 (the
    /// recorder's migration) to 131 leave it closed; migration 132 opens it
    /// while the recorder is installed. On a database before 132 (or without
    /// the recorder) no session is live and this returns the scoped viewer. And
    /// `epigraph_elevation_live` answers nothing on a connection that does not
    /// declare the recorder ([`crate::ACCESS_RECORDER_GUC`]), so a pool whose
    /// process does not record (every pool not built by
    /// `ScopedPool::connect_recording_elevated_access`) returns the scoped
    /// viewer even on a database whose gate is open.
    ///
    /// **A privileged pool never elevates.** On a login that skips row
    /// security (a superuser, a BYPASSRLS role) or is a maintenance member,
    /// 125 answers no live session, so the scoped viewer comes back: there no
    /// row policy would narrow the elevated shape's always-true fragment, and
    /// no refusal would stop a write decided on what it read.
    ///
    /// **A failure of the liveness check degrades to the scoped viewer** (a
    /// warning, never an error): a database without migration 125 under a
    /// newer binary, a transient fault. Not elevating is the safe direction.
    /// A failure of the membership read is still an error, as in
    /// [`Self::resolve`].
    ///
    /// The ONLY constructor of the elevated shape.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the membership query fails.
    pub async fn resolve_elevated(
        scoped: &ScopedPool,
        principal: Uuid,
        elv: Option<Uuid>,
        family: Uuid,
    ) -> Result<Self, DbError> {
        let viewer = Self::resolve(scoped.inner(), principal).await?;
        let live = match Self::elevation_live(scoped, &viewer, elv, family).await {
            Ok(live) => live,
            Err(e) => {
                tracing::warn!(
                    target: "elevation",
                    principal = %principal,
                    error = %e,
                    "elevation liveness check failed; serving the request unelevated"
                );
                None
            }
        };
        let Some(elevation) = live else {
            return Ok(viewer);
        };
        match viewer.shape {
            ViewerShape::Scoped {
                principal,
                group_ids,
                writable,
            } => Ok(Viewer {
                shape: ViewerShape::Elevated {
                    principal,
                    group_ids,
                    writable,
                    elevation,
                },
            }),
            // `resolve` builds only the scoped shape; anything else is kept
            // exactly as it is rather than widened.
            shape => Ok(Viewer { shape }),
        }
    }

    /// The live session for (`elv`, `family`) as the stamped `viewer`'s
    /// principal, or `None`. Cross-checked against what was asked: the
    /// family, and the session id when one was claimed.
    async fn elevation_live(
        scoped: &ScopedPool,
        viewer: &Viewer,
        elv: Option<Uuid>,
        family: Uuid,
    ) -> Result<Option<Elevation>, DbError> {
        let mut conn = scoped.read_as(viewer).await?;
        let live = ElevationCeremony::live(&mut conn, elv, family).await?;
        conn.commit().await?;
        Ok(live.and_then(|l| {
            let matches = l.family_id == family && elv.is_none_or(|id| id == l.session_id);
            matches.then_some(Elevation {
                session_id: l.session_id,
                family_id: l.family_id,
                assignment_id: l.assignment_id,
                connector: l.mode == "connector",
                expires_at: l.expires_at,
            })
        }))
    }

    /// The unrestricted viewer, BORROWED from the [`MaintenanceLease`] that
    /// only a maintenance-role connection can produce. Its
    /// [`Self::bypass_reason`] is the one the lease was issued (and logged)
    /// under.
    ///
    /// Production code asks for a [`crate::MaintenanceSession`] instead, which
    /// also ties the viewer to the CONNECTION; a lease is a separate value from
    /// the `MaintenanceConn` it was handed out with.
    ///
    /// # The viewer cannot outlive its lease
    ///
    /// The block is pinned to `E0505`, not to "does not compile", so a typo in
    /// it cannot pass for the guarantee:
    ///
    /// ```compile_fail,E0505
    /// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
    /// use epigraph_db::visibility::{SystemReason, Viewer};
    /// let (_conn, lease) = scoped
    ///     .unscoped_for_maintenance(SystemReason::EmbeddingBackfill)
    ///     .await?;
    /// let viewer = Viewer::system(&lease);
    /// drop(lease);
    /// let _ = viewer.bypass_bind(); // the viewer is still borrowed. E0505.
    /// # Ok(()) }
    /// ```
    ///
    /// The same lines in the legitimate order compile:
    ///
    /// ```
    /// # async fn f(scoped: &epigraph_db::ScopedPool) -> Result<(), epigraph_db::DbError> {
    /// use epigraph_db::visibility::{SystemReason, Viewer};
    /// let (_conn, lease) = scoped
    ///     .unscoped_for_maintenance(SystemReason::EmbeddingBackfill)
    ///     .await?;
    /// let viewer = Viewer::system(&lease);
    /// let _ = viewer.bypass_bind();
    /// drop(lease);
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub const fn system(lease: &MaintenanceLease) -> &Self {
        &lease.viewer
    }

    /// An OWNED copy of this viewer's scoped read authority, for a task that
    /// outlives the request that resolved it.
    ///
    /// [`Viewer`] is not `Clone`, on purpose (see the type doc). This is the
    /// narrow replacement, and it exists because production call sites
    /// genuinely need one: a detached `tokio::spawn` cannot borrow the request's
    /// viewer across its `'static` bound, and re-resolving inside the task would
    /// read the principal's membership at task start rather than at request
    /// time. The elevation routes use it too, to end or ask for an elevation as
    /// the principal rather than as the elevation.
    ///
    /// # An elevated viewer detaches DOWNGRADED
    ///
    /// The copy of an elevated viewer is the principal's plain scoped viewer:
    /// its own groups, no elevation (its connections stamp the elevation pair
    /// empty). An elevation is a property of one request bound to a live
    /// session, re-checked by the database on every statement; a detached task
    /// outlives the request and is not part of that session.
    ///
    /// # Why the return type is `Option`
    ///
    /// `None` for the unrestricted shape, and that is the point rather than a
    /// limitation. The unrestricted shape's authority is not a property of a
    /// principal that can be copied around; it is one half of a pair whose other
    /// half is a maintenance-role connection, and
    /// [`crate::MaintenanceSession`] owns that pairing. There is no argument you
    /// can pass to make this hand one back: the `Some` arm rebuilds a `Scoped`
    /// viewer from `Scoped` fields, so the unrestricted arm is unreachable by
    /// construction and not by a check that could be relaxed later.
    ///
    /// This viewer plus ONE team it may write only through its live human
    /// (owner decision D-V3, migration 206), for the author-stamped transaction
    /// of a single team write.
    ///
    /// The grant is a [`crate::repos::TeamWriteGrant`], which only
    /// `ClaimRepository::resolve_write_decl` mints, from migration 206's
    /// `epigraph_writable_teams` answering `via = 'operator'`. That is the same
    /// rule the claims trigger's writer scope applies
    /// (`epigraph_require_writer_scope` -> `epigraph_operator_writes_group`).
    /// So the stamp then agrees with the trigger. Without it, 077's `WITH CHECK`
    /// would refuse a write the trigger admits.
    ///
    /// The team is added to BOTH the read set and the writable set: the
    /// claim's `INSERT ... RETURNING` and the derived rows' reads must see the
    /// row the transaction just wrote.
    ///
    /// `None` unless this is a plain scoped viewer of the grant's own agent.
    /// An elevated viewer cannot write, and a bypass viewer has no principal.
    #[must_use]
    pub fn with_team_write_grant(&self, grant: &crate::repos::TeamWriteGrant) -> Option<Viewer> {
        match &self.shape {
            ViewerShape::Scoped {
                principal,
                group_ids,
                writable,
            } if *principal == grant.agent => {
                let mut group_ids = group_ids.clone();
                let mut writable = writable.clone();
                group_ids.push(grant.group);
                writable.push(grant.group);
                group_ids.sort_unstable();
                group_ids.dedup();
                writable.sort_unstable();
                writable.dedup();
                Some(Viewer {
                    shape: ViewerShape::Scoped {
                        principal: *principal,
                        group_ids,
                        writable,
                    },
                })
            }
            _ => None,
        }
    }

    /// Callers must fail CLOSED on `None` — refuse the work — rather than
    /// substituting any other viewer.
    #[must_use]
    pub fn detach_scoped(&self) -> Option<Viewer> {
        match &self.shape {
            ViewerShape::Scoped {
                principal,
                group_ids,
                writable,
            }
            | ViewerShape::Elevated {
                principal,
                group_ids,
                writable,
                ..
            } => Some(Viewer {
                shape: ViewerShape::Scoped {
                    principal: *principal,
                    group_ids: group_ids.clone(),
                    writable: writable.clone(),
                },
            }),
            ViewerShape::Bypass { .. } => None,
        }
    }

    /// The authenticated principal, when there is one.
    ///
    /// `Some` for `Scoped` and `Elevated`, `None` for `Bypass`. Deliberately **not** flattened
    /// into an `Option<Uuid>`-shaped convenience anywhere else: callers that
    /// care about the difference must `match`, and callers that do not should
    /// not be reaching for the principal at all.
    #[must_use]
    pub const fn principal(&self) -> Option<Uuid> {
        match self.shape {
            ViewerShape::Scoped { principal, .. } | ViewerShape::Elevated { principal, .. } => {
                Some(principal)
            }
            ViewerShape::Bypass { .. } => None,
        }
    }

    /// The group set to bind as `$V` in a scoped query, sorted and deduplicated.
    ///
    /// `None` for `Bypass` and for `Elevated` — both emit the always-true read
    /// fragment, so neither has a bind to supply. (An elevated viewer's own
    /// groups still reach the database: the pool stamps them as
    /// `epigraph.group_ids` through [`Self::session_groups`].)
    #[must_use]
    pub fn group_bind(&self) -> Option<&[Uuid]> {
        match &self.shape {
            ViewerShape::Scoped { group_ids, .. } => Some(group_ids),
            ViewerShape::Bypass { .. } | ViewerShape::Elevated { .. } => None,
        }
    }

    /// The group set the pool stamps as `epigraph.group_ids`: the principal's
    /// own groups for `Scoped` AND `Elevated`, nothing for `Bypass`.
    ///
    /// Distinct from [`Self::group_bind`] only for the elevated shape, whose
    /// in-query predicate is always-true while the row policies must still see
    /// its own groups (its scoped arms admit exactly those; the elevated arms
    /// admit the rest, and only while `epigraph_is_elevated()` holds).
    pub(crate) fn session_groups(&self) -> Option<&[Uuid]> {
        match &self.shape {
            ViewerShape::Scoped { group_ids, .. } | ViewerShape::Elevated { group_ids, .. } => {
                Some(group_ids)
            }
            ViewerShape::Bypass { .. } => None,
        }
    }

    /// The live elevation this viewer carries: `Some` only for a viewer built
    /// by [`Self::resolve_elevated`] after the database answered for the
    /// session.
    #[must_use]
    pub const fn elevation(&self) -> Option<&Elevation> {
        match &self.shape {
            ViewerShape::Elevated { elevation, .. } => Some(elevation),
            ViewerShape::Scoped { .. } | ViewerShape::Bypass { .. } => None,
        }
    }

    /// `true` for an elevated viewer (see [`Self::elevation`]).
    #[must_use]
    pub const fn is_elevated(&self) -> bool {
        matches!(self.shape, ViewerShape::Elevated { .. })
    }

    /// The subset of groups the principal may write to (role `admin` or
    /// `writer`). Empty for `Bypass` — write authority is not what a bypass
    /// grants, and a maintenance job that writes does so without a group.
    #[must_use]
    pub fn writable_groups(&self) -> &[Uuid] {
        match &self.shape {
            ViewerShape::Scoped { writable, .. } | ViewerShape::Elevated { writable, .. } => {
                writable
            }
            ViewerShape::Bypass { .. } => &[],
        }
    }

    /// The writable group set, in the same `Option` shape as [`Self::group_bind`].
    ///
    /// `None` for `Bypass`, so the two binds a scoped statement needs are read
    /// through symmetric accessors and a `Bypass` viewer cannot be mistaken for
    /// one with an empty writable set.
    ///
    /// The elevated shape keeps its SCOPED writable set: elevation widens
    /// reads only, and the pool refuses it a write transaction regardless.
    #[must_use]
    pub fn writable_bind(&self) -> Option<&[Uuid]> {
        match &self.shape {
            ViewerShape::Scoped { writable, .. } | ViewerShape::Elevated { writable, .. } => {
                Some(writable)
            }
            ViewerShape::Bypass { .. } => None,
        }
    }

    /// The SQL this viewer contributes to a tenancy-aware read.
    ///
    /// **Exactly two distinct strings**: the scoped one, and the single space
    /// `Bypass` and `Elevated` share. `{alias}` is substituted
    /// by the caller with the table alias the predicate applies to; `$V` is the
    /// single optional bind, supplied from [`Self::group_bind`] — from the
    /// *same* `Viewer` value, which is what makes qual/GUC coherence (plan §4.5)
    /// checkable rather than merely intended.
    ///
    /// Three properties are load-bearing and are pinned by unit tests:
    ///
    /// * **It is written inline.** No `epigraph_visible()` call: a SQL function
    ///   here would rest on an inlining assumption the planner is free to break,
    ///   and would add one more `SECURITY DEFINER`-adjacent surface to `REVOKE`.
    /// * **`visibility = 'public'` comes FIRST.** Cheap-first for the executor,
    ///   and it syntactically matches the leading disjunct of the RLS `USING`
    ///   clause in migration 077 — the property that lets RLS never reject a row
    ///   the app-emitted qual already returned.
    /// * **`Bypass` emits a single space, not an empty string.** The fragment is
    ///   spliced between other SQL tokens; an empty string would join them.
    ///
    /// The `edges` variant carrying the co-ownership INTERSECTION is
    /// [`Self::edge_predicate_fragment`] (PR-13). This fragment stays the one
    /// for every single-owner table, and is what
    /// `/* {VISIBILITY:<alias>} */` splices.
    #[must_use]
    pub const fn predicate_fragment(&self) -> &'static str {
        match self.shape {
            ViewerShape::Scoped { .. } => {
                " AND ({alias}.visibility = 'public' \
                   OR {alias}.owner_group_id = ANY($V::uuid[])) "
            }
            // Elevated: the always-true READ fragment (DESIGN 6.3, EQ-13 b).
            // The widening is the database's: on an application connection
            // the row policies decide, through `epigraph_is_elevated()`.
            ViewerShape::Bypass { .. } | ViewerShape::Elevated { .. } => " ",
        }
    }

    /// [`Self::predicate_fragment`] for `edges`, which has TWO owning groups.
    ///
    /// `edges.co_owner_group_id` (migration 072) is the second owner of a
    /// cross-group edge — an edge whose endpoints are private to different
    /// groups G and H. It is `NULL` for every single-owner edge, which is the
    /// overwhelming majority, and the `IS NULL` disjunct short-circuits there.
    ///
    /// **The group clause is an INTERSECTION, not a union.** A co-owned edge is
    /// visible only to a principal in *both* G and H:
    ///
    /// ```sql
    /// AND (e.visibility = 'public'
    ///      OR (e.owner_group_id = ANY($V::uuid[])
    ///          AND (e.co_owner_group_id IS NULL
    ///               OR e.co_owner_group_id = ANY($V::uuid[]))))
    /// ```
    ///
    /// A union would defeat the point of the column: the edge exists precisely
    /// so that privatizing into two groups neither loses data nor discloses to
    /// one group an edge naming the other group's claim. Membership in G alone
    /// must not be enough.
    ///
    /// The same three properties [`Self::predicate_fragment`] is pinned on hold
    /// here and are pinned by sibling unit tests, because a guarantee that only
    /// half the fragments carry is not a guarantee:
    ///
    /// * **inline**, no `epigraph_*()` call;
    /// * **`visibility = 'public'` leads**, so it stays a syntactic match for
    ///   the leading disjunct of migration 077's `edges_tenancy` `USING`
    ///   clause (the clause is written out in migration 072's header, next to
    ///   the column, so PR-17 cannot re-derive a non-matching one);
    /// * **`Bypass` emits a single space**, not an empty string.
    ///
    /// `$V` appears TWICE and resolves to ONE bind index —
    /// [`Self::render_predicate`] replaces every occurrence — so a spliced
    /// statement still binds [`Self::group_bind`] exactly once.
    #[must_use]
    pub const fn edge_predicate_fragment(&self) -> &'static str {
        match self.shape {
            ViewerShape::Scoped { .. } => {
                " AND ({alias}.visibility = 'public' \
                   OR ({alias}.owner_group_id = ANY($V::uuid[]) \
                       AND ({alias}.co_owner_group_id IS NULL \
                            OR {alias}.co_owner_group_id = ANY($V::uuid[])))) "
            }
            ViewerShape::Bypass { .. } | ViewerShape::Elevated { .. } => " ",
        }
    }

    /// The SQL this viewer contributes to a tenancy-aware **write**.
    ///
    /// The write-side counterpart of [`Self::predicate_fragment`], spliced by
    /// `/* {WRITABLE:<alias>} */` into the `WHERE` clause of an `UPDATE` or a
    /// `DELETE`. **Exactly two distinct strings**, one per shape, for the same
    /// reason the read fragments are.
    ///
    /// Three differences from the read fragment, each load-bearing:
    ///
    /// * **The placeholder is `$W`, not `$V`.** It is filled from
    ///   [`Self::writable_bind`] — the `admin`/`writer` subset — where the read
    ///   fragments are filled from [`Self::group_bind`]. The distinct token is
    ///   what makes "which array does this statement authorize against" legible
    ///   in the fragment source, instead of inferable only from which accessor
    ///   the call site happened to bind. A gate that reads correctly but binds
    ///   the read array is a read gate wearing a write gate's clothes; it passes
    ///   every test that only checks a stranger is refused, because a stranger
    ///   is in neither set.
    /// * **There is no `visibility = 'public'` disjunct.** Public is a READ
    ///   grant. A row being world-readable says nothing about who may modify it,
    ///   and carrying the read fragment's leading disjunct here would make every
    ///   public row writable by every authenticated principal — the widest
    ///   possible fail-open, spelled as an apparent symmetry.
    /// * **It constrains WHICH ROW, never WHAT VALUE.** A `WHERE` predicate
    ///   selects the rows a statement may touch; it cannot constrain the values
    ///   a `SET` clause assigns. An `UPDATE … SET owner_group_id = <a group I
    ///   write to>` on a row I may already write therefore still succeeds, and
    ///   closing that requires a `WITH CHECK`-shaped control on the NEW row
    ///   rather than a predicate on the old one.
    ///
    /// `Bypass` emits a single space, not an empty string, for the reason
    /// [`Self::predicate_fragment`] documents — and it emits no `$W`, so a
    /// bypass write binds nothing and the statement's arity is unchanged.
    #[must_use]
    pub const fn writable_fragment(&self) -> &'static str {
        match self.shape {
            // Elevated keeps the SCOPED write fragment: elevation widens reads
            // only.
            ViewerShape::Scoped { .. } | ViewerShape::Elevated { .. } => {
                " AND {alias}.owner_group_id = ANY($W::uuid[]) "
            }
            ViewerShape::Bypass { .. } => " ",
        }
    }

    /// [`Self::predicate_fragment`] with its two placeholders filled in.
    ///
    /// `{alias}` becomes `alias`; `$V` becomes `$<bind_index>`. A `Bypass`
    /// viewer renders to `" "` — the same single space the fragment returns,
    /// preserved for the same reason (it is spliced between SQL tokens).
    ///
    /// `bind_index` is the positional parameter the caller will bind
    /// [`Self::group_bind`] to. It is the caller's job to pick a free one; there
    /// is no way for this function to know how many binds the surrounding
    /// statement already has.
    #[must_use]
    pub fn render_predicate(&self, alias: &str, bind_index: usize) -> String {
        self.render_fragment(self.predicate_fragment(), alias, bind_index, "$V")
    }

    /// [`Self::edge_predicate_fragment`] with its placeholders filled in.
    ///
    /// `{alias}` becomes `alias` at all four occurrences; **both** `$V`
    /// occurrences become the SAME `$<bind_index>`, so the statement still
    /// binds [`Self::group_bind`] once. A `Bypass` viewer renders to `" "`.
    #[must_use]
    pub fn render_edge_predicate(&self, alias: &str, bind_index: usize) -> String {
        self.render_fragment(self.edge_predicate_fragment(), alias, bind_index, "$V")
    }

    /// [`Self::writable_fragment`] with its placeholders filled in.
    ///
    /// `{alias}` becomes `alias`; **`$W`** — not `$V` — becomes
    /// `$<bind_index>`, and `bind_index` is the positional parameter the caller
    /// will bind [`Self::writable_bind`] to. A `Bypass` viewer renders to `" "`
    /// and therefore emits no bind at all.
    #[must_use]
    pub fn render_writable_predicate(&self, alias: &str, bind_index: usize) -> String {
        self.render_fragment(self.writable_fragment(), alias, bind_index, "$W")
    }

    /// Shared substitution for all three fragments.
    ///
    /// `Bypass` short-circuits to `" "` rather than running `replace` over the
    /// bypass fragment, so a `Bypass` render can never emit a `$` — the
    /// property `a_bypass_splice_leaves_no_bind_and_no_placeholder` asserts.
    ///
    /// `placeholder` is the fragment's bind token — `"$V"` for the two read
    /// fragments, `"$W"` for the write one. It is a parameter rather than a
    /// constant precisely so the two sides cannot share a token: a single
    /// spelling would let a write fragment be rendered by a read call site, and
    /// the resulting statement would bind the read array into the write
    /// predicate with no textual evidence that anything was wrong.
    fn render_fragment(
        &self,
        fragment: &'static str,
        alias: &str,
        bind_index: usize,
        placeholder: &'static str,
    ) -> String {
        match self.shape {
            ViewerShape::Bypass { .. } => " ".to_string(),
            // An elevated read fragment is `" "` already, so it renders to
            // `" "` and emits no bind; its write fragment is the scoped one.
            ViewerShape::Scoped { .. } | ViewerShape::Elevated { .. } => fragment
                .replace("{alias}", alias)
                .replace(placeholder, &format!("${bind_index}")),
        }
    }

    /// Replace every `/* {VISIBILITY:<alias>} */` and
    /// `/* {EDGE_VISIBILITY:<alias>} */` marker in `sql` with
    /// [`Self::render_predicate`] / [`Self::render_edge_predicate`] for that
    /// alias, at `first_bind`.
    ///
    /// Every marker in one statement — of EITHER spelling — resolves to the
    /// SAME bind index. A statement with two CTEs over `claims` filters both
    /// and reads one `$V`; a statement joining `evidence e` to `edges ed`
    /// filters both with one `$V` too, one marker per spelling.
    ///
    /// # Panics
    ///
    /// Panics when `sql` contains no marker of either spelling. This is
    /// deliberate and it is the point of the function: a read that takes a
    /// `&Viewer` and does not use it is a fail-open that compiles, passes every
    /// "a stranger cannot read" test (because it returns *more*, not less), and
    /// is invisible in a diff. The input is a `&'static str` the developer wrote
    /// three lines above the call, so the panic is a compile-time-shaped error
    /// that happens to fire at first execution — the first test that touches the
    /// query, not a user-facing path.
    ///
    /// Also panics on a marker that is opened and never closed.
    #[must_use]
    pub fn splice(&self, sql: &str, first_bind: usize) -> String {
        assert!(
            sql.contains(VISIBILITY_MARKER_PREFIX) || sql.contains(EDGE_VISIBILITY_MARKER_PREFIX),
            "Viewer::splice called on SQL with no {VISIBILITY_MARKER_PREFIX}…{VISIBILITY_MARKER_SUFFIX} \
             or {EDGE_VISIBILITY_MARKER_PREFIX}…{VISIBILITY_MARKER_SUFFIX} \
             marker. A read that takes a Viewer and does not filter on it is a \
             fail-open. SQL was:\n{sql}"
        );
        assert!(
            !sql.contains(WRITABLE_MARKER_PREFIX),
            "Viewer::splice called on SQL carrying a \
             {WRITABLE_MARKER_PREFIX}…{VISIBILITY_MARKER_SUFFIX} marker. The \
             write marker binds writable_bind() and this function binds \
             group_bind(); one statement cannot resolve both to the single bind \
             index this mechanism guarantees. Use Viewer::splice_write, and do \
             not mix the spellings in one statement. SQL was:\n{sql}"
        );

        // Two passes. The edge spelling goes FIRST only for readability: the two
        // prefixes are disjoint strings and neither rendered fragment contains
        // either prefix, so the passes are order-independent.
        let edges_done = self.substitute_markers(
            sql,
            EDGE_VISIBILITY_MARKER_PREFIX,
            |v, alias| v.render_edge_predicate(alias, first_bind),
            sql,
        );
        let out = self.substitute_markers(
            &edges_done,
            VISIBILITY_MARKER_PREFIX,
            |v, alias| v.render_predicate(alias, first_bind),
            sql,
        );
        Self::assert_no_residual_marker(&out, sql);
        out
    }

    /// Replace every `/* {WRITABLE:<alias>} */` marker in `sql` with
    /// [`Self::render_writable_predicate`] for that alias, at `first_bind`.
    ///
    /// The write-side twin of [`Self::splice`], and deliberately a SEPARATE
    /// function rather than a third pass inside it. Every marker in one
    /// statement resolves to the SAME bind index — the invariant that makes N
    /// markers cost one bind — and that is only sound while every marker in the
    /// statement wants the same array. This function's markers want
    /// [`Self::writable_bind`]; `splice`'s want [`Self::group_bind`]. Keeping
    /// them apart, and refusing a statement that carries both, preserves the
    /// invariant byte-for-byte instead of quietly widening it.
    ///
    /// The conditional-bind idiom at the call site is the same one the read
    /// sites use, and it is not optional:
    ///
    /// ```ignore
    /// let sql = viewer.splice_write("UPDATE evidence AS e SET … WHERE e.id = $1 /* {WRITABLE:e} */", 3);
    /// let mut q = sqlx::query(&sql).bind(id).bind(content);
    /// if let Some(w) = viewer.writable_bind() { q = q.bind(w); }
    /// ```
    ///
    /// A `Bypass` viewer renders `" "`, emits no `$3`, and must therefore bind
    /// nothing; `writable_bind()` returning `None` for `Bypass` is what makes
    /// the guard and the rendered arity agree.
    ///
    /// # Panics
    ///
    /// Panics when `sql` contains no `/* {WRITABLE:…} */` marker — the same
    /// anti-fail-open control [`Self::splice`] carries, for the same reason: a
    /// write that takes a `&Viewer` and does not constrain on it is a fail-open
    /// that compiles and is invisible in a diff.
    ///
    /// Panics when `sql` also carries a read marker (see above), and when a
    /// marker of any spelling survives into the output.
    ///
    /// Also panics on a marker that is opened and never closed.
    #[must_use]
    pub fn splice_write(&self, sql: &str, first_bind: usize) -> String {
        assert!(
            sql.contains(WRITABLE_MARKER_PREFIX),
            "Viewer::splice_write called on SQL with no \
             {WRITABLE_MARKER_PREFIX}…{VISIBILITY_MARKER_SUFFIX} marker. A write \
             that takes a Viewer and does not constrain the rows it may touch is \
             a fail-open. SQL was:\n{sql}"
        );
        assert!(
            !sql.contains(VISIBILITY_MARKER_PREFIX) && !sql.contains(EDGE_VISIBILITY_MARKER_PREFIX),
            "Viewer::splice_write called on SQL carrying a READ marker. The read \
             predicate binds group_bind() — every group the principal can SEE — \
             and this function binds writable_bind(); resolving both to one bind \
             index would authorize a write against the read set. Split the \
             statement, or filter the read half in a separate query. SQL was:\n{sql}"
        );

        let out = self.substitute_markers(
            sql,
            WRITABLE_MARKER_PREFIX,
            |v, alias| v.render_writable_predicate(alias, first_bind),
            sql,
        );
        Self::assert_no_residual_marker(&out, sql);
        out
    }

    /// No marker of ANY spelling may survive into spliced output.
    ///
    /// This is not redundant with the input assertions, and it is the check that
    /// catches the fail-open the write mechanism itself introduces: an
    /// unsubstituted `/* {WRITABLE:e} */` is a **valid SQL comment**. It parses,
    /// it executes, it gates nothing, and it is invisible in review because the
    /// marker is right there in the statement looking like it did its job. The
    /// missing-marker panic cannot catch it — the marker is present, it was
    /// simply never replaced, which is what a marker spliced by the wrong
    /// function or misspelled by one character produces.
    fn assert_no_residual_marker(out: &str, original: &str) {
        for prefix in [
            VISIBILITY_MARKER_PREFIX,
            EDGE_VISIBILITY_MARKER_PREFIX,
            WRITABLE_MARKER_PREFIX,
        ] {
            assert!(
                !out.contains(prefix),
                "a {prefix}…{VISIBILITY_MARKER_SUFFIX} marker survived \
                 substitution. An unsubstituted marker is a valid SQL comment: \
                 the statement runs, unfiltered, and looks filtered. \
                 SQL was:\n{original}\nrendered as:\n{out}"
            );
        }
    }

    /// One substitution pass for one marker spelling.
    ///
    /// `original` is the caller's SQL, carried through solely so a panic names
    /// the literal the developer wrote rather than a half-substituted string.
    fn substitute_markers(
        &self,
        sql: &str,
        prefix: &str,
        render: impl Fn(&Self, &str) -> String,
        original: &str,
    ) -> String {
        let mut out = String::with_capacity(sql.len() + 96);
        let mut rest = sql;
        while let Some(open) = rest.find(prefix) {
            out.push_str(&rest[..open]);
            let after_prefix = &rest[open + prefix.len()..];
            let close = after_prefix
                .find(VISIBILITY_MARKER_SUFFIX)
                .unwrap_or_else(|| {
                    panic!(
                        "unterminated visibility marker: expected \
                     {VISIBILITY_MARKER_SUFFIX} after {prefix} in:\n{original}"
                    )
                });
            let alias = after_prefix[..close].trim();
            assert!(
                !alias.is_empty(),
                "empty alias in visibility marker in:\n{original}"
            );
            out.push_str(&render(self, alias));
            rest = &after_prefix[close + VISIBILITY_MARKER_SUFFIX.len()..];
        }
        out.push_str(rest);
        out
    }

    /// The `$N::bool` bypass flag for the static-form read sites (the
    /// `sqlx::query!` macro reads and their runtime siblings), which cannot
    /// take a spliced literal.
    ///
    /// `true` for `Bypass` AND `Elevated`: the same always-true read the
    /// fragment renders, so a static-form read agrees with a spliced one.
    ///
    /// `true` disables the predicate the same way an emitted-nothing fragment
    /// does; `false` leaves `visibility = 'public' OR owner_group_id = ANY(...)`
    /// deciding. Pair it with [`Self::group_bind`]`.unwrap_or(&[])` — a `Bypass`
    /// viewer has no group bind, and the empty array is inert behind a `true`
    /// short-circuit.
    #[must_use]
    pub const fn bypass_bind(&self) -> bool {
        self.is_bypass() || self.is_elevated()
    }

    /// `true` for the UNRESTRICTED (maintenance) shape only.
    ///
    /// `false` for an elevated viewer, deliberately: an elevated viewer is not
    /// a maintenance viewer, must never be routed to a maintenance connection,
    /// and the maintenance enumerators that `debug_assert!` this refuse it.
    #[must_use]
    pub const fn is_bypass(&self) -> bool {
        matches!(self.shape, ViewerShape::Bypass { .. })
    }

    /// The reason a bypass viewer exists, for logs and metrics.
    #[must_use]
    pub const fn bypass_reason(&self) -> Option<SystemReason> {
        match self.shape {
            ViewerShape::Bypass { reason } => Some(reason),
            ViewerShape::Scoped { .. } | ViewerShape::Elevated { .. } => None,
        }
    }

    /// Test-only scoped constructor.
    ///
    /// `#[cfg(test)]` is on the DEFINITION rather than behind a cargo feature
    /// on purpose: a feature can be switched on from a dependent crate's build
    /// graph, and then this constructor is reachable in production.
    ///
    /// The writable set is taken to equal the group set, which is the
    /// permissive choice — a test that wants to prove a *reader* cannot write
    /// must build its fixture through `resolve`.
    #[cfg(test)]
    #[must_use]
    pub fn test_scoped(principal: Uuid, group_ids: Vec<Uuid>) -> Self {
        let mut group_ids = group_ids;
        group_ids.sort_unstable();
        group_ids.dedup();
        let writable = group_ids.clone();
        Viewer {
            shape: ViewerShape::Scoped {
                principal,
                group_ids,
                writable,
            },
        }
    }

    /// Test-only `Bypass` viewer.
    ///
    /// Maintenance enumerators (`find_claims_needing_embeddings`,
    /// `MassFunctionRepository::list_claim_ids`, …) `debug_assert!(viewer.is_bypass())`
    /// precisely because a `Scoped` viewer there would silently skip every other
    /// tenant's rows — leaving them unembedded, or their beliefs stale, forever.
    /// Their tests therefore need a real `Bypass`, not a permissive `Scoped`.
    ///
    /// Production builds one only via `ScopedPool::unscoped_for_maintenance`,
    /// which hands back a [`MaintenanceLease`] proving the connection is a
    /// maintenance connection. That is deliberately heavy for an in-crate unit
    /// test, so this mirrors [`Self::test_scoped`] — including `#[cfg(test)]` on
    /// the DEFINITION, so no dependent crate's feature graph can make it
    /// reachable in production.
    #[cfg(test)]
    #[must_use]
    pub fn test_bypass(reason: SystemReason) -> Self {
        Viewer {
            shape: ViewerShape::Bypass { reason },
        }
    }

    /// Test-only elevated viewer, for the fragment and accessor unit tests
    /// below. `#[cfg(test)]` on the DEFINITION, as for its two siblings; the
    /// construction ratchet in `no_anonymous_viewer.rs` counts it.
    #[cfg(test)]
    #[must_use]
    pub fn test_elevated(principal: Uuid, group_ids: Vec<Uuid>) -> Self {
        let writable = group_ids.clone();
        Viewer {
            shape: ViewerShape::Elevated {
                principal,
                group_ids,
                writable,
                elevation: Elevation {
                    session_id: Uuid::new_v4(),
                    family_id: Uuid::new_v4(),
                    assignment_id: Uuid::new_v4(),
                    connector: false,
                    expires_at: Utc::now(),
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_lists_every_variant_exactly_once() {
        // The exhaustive `match` that pairs with this lives in
        // tests/no_anonymous_viewer.rs, where it is compiled against the public
        // enum. Here we only check ALL has no duplicates.
        //
        // The COUNT deliberately is not asserted here. It is a
        // monotone-decreasing ratchet in tests/viewer_ratchet.rs, and PR-04
        // removed the `assert_eq!(…, 10)` from this file and from
        // no_anonymous_viewer.rs so the number lives in exactly one place. Three
        // equality assertions on one count is three files to edit the first time
        // a bypass is legitimately removed — which is how a ratchet quietly
        // stops ratcheting.
        let mut seen = std::collections::HashSet::new();
        for r in SystemReason::ALL {
            assert!(seen.insert(*r), "duplicate in SystemReason::ALL: {r:?}");
        }
        assert!(!SystemReason::ALL.is_empty());
    }

    #[test]
    fn reason_labels_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for r in SystemReason::ALL {
            assert!(seen.insert(r.as_str()), "duplicate label for {r:?}");
        }
    }

    #[test]
    fn scoped_viewer_exposes_principal_and_groups() {
        let principal = Uuid::new_v4();
        let g1 = Uuid::new_v4();
        let g2 = Uuid::new_v4();
        let v = Viewer::test_scoped(principal, vec![g2, g1, g1]);

        assert_eq!(v.principal(), Some(principal));
        assert!(!v.is_bypass());
        assert_eq!(v.bypass_reason(), None);

        let bind = v.group_bind().expect("scoped viewer binds its groups");
        assert_eq!(bind.len(), 2, "duplicates are collapsed");
        assert!(bind.windows(2).all(|w| w[0] < w[1]), "bind is sorted");
        assert_eq!(v.writable_groups().len(), 2);
    }

    #[test]
    fn public_only_viewer_reads_public_rows_and_writes_nothing() {
        let v = Viewer::public_only();

        assert_eq!(v.principal(), Some(Uuid::nil()));
        assert!(!v.is_bypass());
        assert!(!v.is_elevated());
        assert_eq!(v.group_bind(), Some(&[][..]), "binds an empty group set");
        assert_eq!(v.writable_bind(), Some(&[][..]), "writes to no group");
        assert!(v.writable_groups().is_empty());

        // The read fragment is the scoped one: public, or a member group.
        let read = v.render_predicate("c", 1);
        assert!(read.contains("c.visibility = 'public'"), "{read}");
        assert!(read.contains("c.owner_group_id = ANY($1"), "{read}");
        assert_ne!(read.trim(), "true", "never the always-true fragment");

        // A detached copy is the same public-only viewer.
        let d = v.detach_scoped().expect("a scoped viewer detaches");
        assert_eq!(d.principal(), Some(Uuid::nil()));
        assert_eq!(d.group_bind(), Some(&[][..]));
    }

    #[test]
    fn bypass_viewer_has_no_principal_and_no_bind() {
        let lease = MaintenanceLease::new(SystemReason::EmbeddingBackfill);
        let v = Viewer::system(&lease);

        assert_eq!(v.principal(), None);
        assert_eq!(v.group_bind(), None);
        assert_eq!(v.writable_bind(), None);
        assert!(v.writable_groups().is_empty());
        assert!(v.is_bypass());
        assert_eq!(v.bypass_reason(), Some(SystemReason::EmbeddingBackfill));
    }

    /// Every shape, and every bypass reason, must map onto EXACTLY TWO distinct
    /// fragments. A third string would mean the predicate had grown a case, and
    /// a case is where a leak lives: the qual would no longer be a syntactic
    /// match for migration 077's `USING` clause on every path.
    #[test]
    fn predicate_fragment_has_exactly_two_distinct_values() {
        let mut seen = std::collections::HashSet::new();
        seen.insert(Viewer::test_scoped(Uuid::new_v4(), vec![]).predicate_fragment());
        seen.insert(
            Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4(), Uuid::new_v4()])
                .predicate_fragment(),
        );
        for reason in SystemReason::ALL {
            seen.insert(Viewer::system(&MaintenanceLease::new(*reason)).predicate_fragment());
        }

        assert_eq!(
            seen.len(),
            2,
            "predicate_fragment must return exactly two distinct strings \
             (one per shape); got {seen:?}"
        );
    }

    /// The elevated shape adds no THIRD read fragment: it renders the same
    /// single space `Bypass` does (EQ-13 b), for both read fragments, so the
    /// two-value guarantee above still holds with it in the set.
    #[test]
    fn the_elevated_shape_renders_the_bypass_read_fragments_and_the_scoped_write_one() {
        let lease = MaintenanceLease::new(SystemReason::DedupSweep);
        let elevated = Viewer::test_elevated(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let scoped = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let bypass = Viewer::system(&lease);

        assert_eq!(elevated.predicate_fragment(), " ");
        assert_eq!(elevated.edge_predicate_fragment(), " ");
        let mut read = std::collections::HashSet::new();
        for v in [&elevated, &scoped, bypass] {
            read.insert(v.predicate_fragment());
            read.insert(v.edge_predicate_fragment());
        }
        assert_eq!(
            read.len(),
            3,
            "scoped plain, scoped edge, and the one shared space: {read:?}"
        );

        // Writes stay scoped: elevation widens reads only.
        assert_eq!(elevated.writable_fragment(), scoped.writable_fragment());
        let w = elevated.render_writable_predicate("e", 3);
        assert!(w.contains("e.owner_group_id = ANY($3::uuid[])"), "{w}");

        // A spliced elevated read emits no bind, exactly as a bypass one.
        let out = elevated.splice(
            "SELECT 1 FROM claims c JOIN edges e ON e.source_id = c.id \
             WHERE true /* {VISIBILITY:c} */ /* {EDGE_VISIBILITY:e} */",
            4,
        );
        assert!(
            !out.contains('$'),
            "an elevated splice binds nothing: {out}"
        );
    }

    /// The accessors of the elevated shape. Each line is one mutation it
    /// catches: `group_bind` handing back the groups (a `$V` the fragment does
    /// not emit, so a bind-arity error at every spliced site); `bypass_bind`
    /// false (the static-form reads stay public-only); `is_bypass` true (an
    /// elevated viewer routed onto the maintenance arms); `session_groups`
    /// empty (the row policies would see a public-only session); the writable
    /// set widened or dropped.
    #[test]
    fn elevated_accessors_widen_the_read_bind_only() {
        let principal = Uuid::new_v4();
        let g = Uuid::new_v4();
        let v = Viewer::test_elevated(principal, vec![g]);

        assert!(v.is_elevated());
        assert!(v.elevation().is_some());
        assert_eq!(v.principal(), Some(principal));
        assert_eq!(v.group_bind(), None, "the always-true fragment binds no $V");
        assert!(v.bypass_bind(), "static-form reads agree with the fragment");
        assert!(
            !v.is_bypass(),
            "an elevated viewer is not a maintenance viewer"
        );
        assert_eq!(v.bypass_reason(), None);
        assert_eq!(
            v.session_groups(),
            Some(&[g][..]),
            "the policies see its own groups"
        );
        assert_eq!(v.writable_bind(), Some(&[g][..]));
        assert_eq!(v.writable_groups(), &[g][..]);

        // And the other two shapes carry no elevation.
        let lease = MaintenanceLease::new(SystemReason::DedupSweep);
        assert!(!Viewer::test_scoped(principal, vec![g]).is_elevated());
        assert!(Viewer::test_scoped(principal, vec![g])
            .elevation()
            .is_none());
        assert!(Viewer::system(&lease).elevation().is_none());
        assert!(!Viewer::test_scoped(principal, vec![g]).bypass_bind());
    }

    /// `detach_scoped` on an elevated viewer DOWNGRADES: the principal's own
    /// scoped authority, no elevation. Mutations caught: returning `None` (a
    /// detached task of an elevated request would fail closed for no reason),
    /// and copying the elevated shape (a detached task would outlive the
    /// session with the always-true fragment).
    #[test]
    fn an_elevated_viewer_detaches_as_its_scoped_self() {
        let principal = Uuid::new_v4();
        let g = Uuid::new_v4();
        let v = Viewer::test_elevated(principal, vec![g]);
        let d = v.detach_scoped().expect("an elevated viewer detaches");

        assert!(!d.is_elevated());
        assert!(d.elevation().is_none());
        assert!(!d.bypass_bind());
        assert_eq!(d.principal(), Some(principal));
        assert_eq!(d.group_bind(), Some(&[g][..]));
        assert_eq!(d.writable_bind(), Some(&[g][..]));
        assert_ne!(
            d.predicate_fragment(),
            " ",
            "the scoped fragment, not always-true"
        );
    }

    #[test]
    fn bypass_fragment_is_a_separator_not_an_empty_string() {
        let lease = MaintenanceLease::new(SystemReason::DedupSweep);
        let frag = Viewer::system(&lease).predicate_fragment();
        assert_eq!(frag, " ");
        assert!(
            !frag.is_empty(),
            "an empty fragment would concatenate the tokens it is spliced between"
        );
    }

    /// The shape of the `Scoped` fragment, asserted rather than described.
    #[test]
    fn scoped_fragment_is_inline_ordered_and_single_bind() {
        let frag = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]).predicate_fragment();

        // No helper-function call: an `epigraph_visible(...)` here would rest on
        // an inlining assumption and add a surface to REVOKE.
        assert!(
            !frag.contains("epigraph_"),
            "the Scoped fragment must be written inline, not as a function call: {frag}"
        );

        // `{alias}` is substituted by the caller, once per disjunct.
        assert_eq!(
            frag.matches("{alias}").count(),
            2,
            "both disjuncts must be alias-qualified: {frag}"
        );

        // One bind, not two: `$V` is the single optional parameter.
        assert_eq!(
            frag.matches("$V").count(),
            1,
            "the Scoped fragment takes exactly one bind: {frag}"
        );

        // ORDERING. `visibility = 'public'` must lead — cheap-first for the
        // executor, and it is the leading disjunct of migration 077's USING.
        let public_at = frag
            .find("visibility = 'public'")
            .expect("the public disjunct must be present verbatim");
        let group_at = frag
            .find("owner_group_id")
            .expect("the group disjunct must be present");
        assert!(
            public_at < group_at,
            "`visibility = 'public'` must come first: {frag}"
        );

        // It is spliceable: leading ` AND `, and it does not close a paren it
        // did not open.
        assert!(frag.starts_with(" AND ("), "fragment shape changed: {frag}");
        assert_eq!(
            frag.matches('(').count(),
            frag.matches(')').count(),
            "unbalanced parentheses: {frag}"
        );
    }

    /// The sibling of `predicate_fragment_has_exactly_two_distinct_values`, for
    /// the same reason and with the same teeth.
    ///
    /// PR-13 added a second fragment. Without this test the two-value guarantee
    /// would silently cover only half the fragments in the module — and it would
    /// stay GREEN while doing so, which is the failure mode a ratchet exists to
    /// prevent.
    #[test]
    fn edge_predicate_fragment_has_exactly_two_distinct_values() {
        let mut seen = std::collections::HashSet::new();
        seen.insert(Viewer::test_scoped(Uuid::new_v4(), vec![]).edge_predicate_fragment());
        seen.insert(
            Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4(), Uuid::new_v4()])
                .edge_predicate_fragment(),
        );
        for reason in SystemReason::ALL {
            seen.insert(Viewer::system(&MaintenanceLease::new(*reason)).edge_predicate_fragment());
        }

        assert_eq!(
            seen.len(),
            2,
            "edge_predicate_fragment must return exactly two distinct strings \
             (one per shape); got {seen:?}"
        );
    }

    /// The sibling of `scoped_fragment_is_inline_ordered_and_single_bind`.
    ///
    /// Same three properties, plus the one that is specific to this fragment:
    /// the group clause is an INTERSECTION (`AND`), not a union. A union would
    /// make the co-ownership column decorative — membership in G alone would
    /// show an edge naming H's private claim.
    #[test]
    fn scoped_edge_fragment_is_inline_ordered_and_an_intersection() {
        let frag =
            Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]).edge_predicate_fragment();

        assert!(
            !frag.contains("epigraph_"),
            "the Scoped edge fragment must be written inline: {frag}"
        );

        // Four alias-qualified column references: visibility, owner_group_id,
        // and co_owner_group_id twice.
        assert_eq!(
            frag.matches("{alias}").count(),
            4,
            "every column reference must be alias-qualified: {frag}"
        );

        // ONE bind index, TWO occurrences. `render_predicate`'s `replace`
        // rewrites every `$V`, so a spliced statement still binds the group
        // array once — asserted end-to-end in
        // `an_edge_marker_binds_one_index_at_both_co_owner_occurrences`.
        assert_eq!(
            frag.matches("$V").count(),
            2,
            "the edge fragment reads the viewer's groups twice, at one bind: {frag}"
        );

        // ORDERING, as in the plain fragment: `visibility = 'public'` leads.
        let public_at = frag
            .find("visibility = 'public'")
            .expect("the public disjunct must be present verbatim");
        let owner_at = frag
            .find("owner_group_id")
            .expect("the group disjunct must be present");
        assert!(
            public_at < owner_at,
            "`visibility = 'public'` must come first: {frag}"
        );

        // THE INTERSECTION. `owner_group_id = ANY(...)` must be joined to the
        // co-owner clause by AND, not OR. Written as a positional assertion
        // rather than a substring match on a hand-copied clause, so a
        // reformatting of the fragment does not make it vacuous.
        let co_at = frag
            .find("co_owner_group_id")
            .expect("the co-owner clause must be present");
        let between = &frag[owner_at..co_at];
        assert!(
            between.contains(" AND "),
            "the co-owner clause must INTERSECT the owner clause, not union \
             with it — a union makes co-ownership decorative: {frag}"
        );
        assert!(
            !between.contains(" OR "),
            "the co-owner clause must not be a disjunct of the owner clause: {frag}"
        );

        // NULL is the single-owner case and must short-circuit the whole
        // co-owner test.
        assert!(
            frag.contains("co_owner_group_id IS NULL"),
            "a single-owner edge (co_owner IS NULL) must remain visible to the \
             owning group: {frag}"
        );

        assert!(frag.starts_with(" AND ("), "fragment shape changed: {frag}");
        assert_eq!(
            frag.matches('(').count(),
            frag.matches(')').count(),
            "unbalanced parentheses: {frag}"
        );
    }

    /// The two fragments are not the same string, and neither is a `Bypass`
    /// fragment. Cheap, and it catches a copy-paste that would silently drop
    /// the co-ownership conjunct from every edge read.
    #[test]
    fn the_edge_fragment_is_not_the_plain_fragment() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        assert_ne!(v.predicate_fragment(), v.edge_predicate_fragment());
        assert!(!v.predicate_fragment().contains("co_owner_group_id"));

        // The two shapes still agree on Bypass: one space, both fragments.
        let lease = MaintenanceLease::new(SystemReason::DedupSweep);
        let b = Viewer::system(&lease);
        assert_eq!(b.predicate_fragment(), " ");
        assert_eq!(b.edge_predicate_fragment(), " ");
    }

    #[test]
    fn an_edge_marker_binds_one_index_at_both_co_owner_occurrences() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let sql = "SELECT 1 FROM edges e WHERE e.valid_to IS NULL \
                   /* {EDGE_VISIBILITY:e} */";
        let out = v.splice(sql, 3);

        assert_eq!(
            out.matches("$3").count(),
            2,
            "both group reads resolve to the caller's single bind: {out}"
        );
        assert_eq!(out.matches("e.co_owner_group_id").count(), 2);
        assert!(
            !out.contains(EDGE_VISIBILITY_MARKER_PREFIX),
            "marker survived"
        );
        assert!(!out.contains("{alias}"), "alias left unsubstituted: {out}");
    }

    /// `repos/evidence.rs::provided_for_claim_as_of`'s shape: `e` is `evidence`
    /// and `ed` is `edges`, in ONE statement. This is the collision that makes a
    /// second marker spelling necessary rather than merely tidy — an
    /// alias-keyed dispatch would have to give both aliases the same fragment.
    #[test]
    fn both_marker_spellings_coexist_in_one_statement_at_one_bind() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let sql = "SELECT 1 FROM evidence e JOIN edges ed ON ed.target_id = e.id \
                   WHERE true /* {VISIBILITY:e} */ /* {EDGE_VISIBILITY:ed} */";
        let out = v.splice(sql, 5);

        // evidence took the plain fragment; edges took the co-ownership one.
        assert!(
            !out.contains("e.co_owner_group_id"),
            "the plain fragment must not name a column `evidence` does not have: {out}"
        );
        assert_eq!(out.matches("ed.co_owner_group_id").count(), 2);
        // One bind index across both spellings: 1 (evidence) + 2 (edges).
        assert_eq!(out.matches("$5").count(), 3, "{out}");
        assert!(!out.contains(VISIBILITY_MARKER_PREFIX), "{out}");
        assert!(!out.contains(EDGE_VISIBILITY_MARKER_PREFIX), "{out}");
    }

    /// The missing-marker panic must still fire for a statement carrying
    /// neither spelling — widening the assertion to accept the edge marker must
    /// not have widened it to accept nothing.
    #[test]
    #[should_panic(expected = "no")]
    fn splicing_a_literal_with_neither_spelling_still_panics() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![]);
        let _ = v.splice("SELECT * FROM edges WHERE valid_to IS NULL", 1);
    }

    #[test]
    fn a_bypass_edge_splice_leaves_no_bind_and_no_placeholder() {
        let lease = MaintenanceLease::new(SystemReason::SchemaContractTest);
        let v = Viewer::system(&lease);
        let sql = "SELECT 1 FROM edges e WHERE true /* {EDGE_VISIBILITY:e} */ AND true";
        let out = v.splice(sql, 4);

        assert!(!out.contains('$'), "a bypass splice binds nothing: {out}");
        assert!(!out.contains("co_owner_group_id"), "{out}");
        assert!(!out.contains(EDGE_VISIBILITY_MARKER_PREFIX), "{out}");
    }

    #[test]
    fn render_substitutes_both_placeholders() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let rendered = v.render_predicate("c", 7);

        assert!(!rendered.contains("{alias}"), "alias left unsubstituted");
        assert!(!rendered.contains("$V"), "bind left unsubstituted");
        assert_eq!(rendered.matches("c.").count(), 2);
        assert_eq!(rendered.matches("$7").count(), 1);
    }

    /// The `search_hybrid_scoped_since` shape: two CTEs over `claims`, one bind.
    #[test]
    fn splicing_two_markers_yields_one_bind_index_twice() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let sql = "WITH dense AS (SELECT 1 FROM claims c WHERE c.is_current /* {VISIBILITY:c} */ LIMIT $3), \
                   lex AS (SELECT 1 FROM claims c WHERE c.is_current /* {VISIBILITY:c} */ LIMIT $3) \
                   SELECT * FROM dense";
        let out = v.splice(sql, 9);

        assert_eq!(out.matches("$9").count(), 2, "both CTEs read the same bind");
        assert_eq!(
            out.matches("visibility = 'public'").count(),
            2,
            "both CTEs are filtered: {out}"
        );
        assert!(!out.contains(VISIBILITY_MARKER_PREFIX), "marker survived");
    }

    #[test]
    fn splicing_distinct_aliases_qualifies_each_independently() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let sql = "SELECT 1 FROM challenges ch JOIN claims c ON c.id = ch.claim_id \
                   WHERE true /* {VISIBILITY:ch} */ /* {VISIBILITY:c} */";
        let out = v.splice(sql, 2);

        assert_eq!(out.matches("ch.visibility").count(), 1);
        assert_eq!(out.matches("c.visibility").count(), 1);
        assert_eq!(out.matches("$2").count(), 2);
    }

    #[test]
    fn a_bypass_splice_leaves_no_bind_and_no_placeholder() {
        let lease = MaintenanceLease::new(SystemReason::SchemaContractTest);
        let v = Viewer::system(&lease);
        let sql = "SELECT 1 FROM claims c WHERE c.is_current /* {VISIBILITY:c} */ AND true";
        let out = v.splice(sql, 4);

        assert!(!out.contains('$'), "a bypass splice binds nothing: {out}");
        assert!(!out.contains("{alias}"), "{out}");
        assert!(!out.contains(VISIBILITY_MARKER_PREFIX), "{out}");
        assert!(
            out.contains("c.is_current   AND true") || out.contains("c.is_current  AND true"),
            "the bypass fragment separates the tokens it sat between: {out}"
        );
    }

    #[test]
    #[should_panic(expected = "no")]
    fn splicing_a_marker_free_literal_panics() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![]);
        let _ = v.splice("SELECT * FROM claims WHERE is_current = true", 1);
    }

    #[test]
    fn bypass_bind_tracks_the_shape() {
        let lease = MaintenanceLease::new(SystemReason::DedupSweep);
        assert!(Viewer::system(&lease).bypass_bind());
        assert!(!Viewer::test_scoped(Uuid::new_v4(), vec![]).bypass_bind());
    }

    #[test]
    fn writable_bind_mirrors_group_bind_for_a_scoped_viewer() {
        let principal = Uuid::new_v4();
        let g = Uuid::new_v4();
        let v = Viewer::test_scoped(principal, vec![g]);

        assert_eq!(v.group_bind(), Some(&[g][..]));
        assert_eq!(v.writable_bind(), Some(&[g][..]));
    }

    // ── the write-side predicate (PR-16, delivered as 16b) ──────────────────
    //
    // Siblings of the read-side fragment tests above, which are deliberately
    // left byte-identical: the write side must inherit the read side's
    // invariants by re-asserting them, not by editing them. A read-side pin
    // weakened as collateral of a write-side change is invisible to every
    // ratchet in the tree.

    #[test]
    fn writable_fragment_has_exactly_two_distinct_values() {
        let scoped = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let lease = MaintenanceLease::new(SystemReason::DedupSweep);
        let bypass = Viewer::system(&lease);

        // Same shape ⇒ same &'static str, regardless of the group set. The
        // fragment is a property of the SHAPE, so a per-viewer fragment (the
        // shape an injection bug would take) cannot arise.
        let other_scoped = Viewer::test_scoped(Uuid::new_v4(), vec![]);
        assert_eq!(scoped.writable_fragment(), other_scoped.writable_fragment());
        assert_ne!(scoped.writable_fragment(), bypass.writable_fragment());
        assert_eq!(
            bypass.writable_fragment(),
            " ",
            "the bypass write fragment must be a single space, not an empty \
             string — it is spliced between SQL tokens"
        );
    }

    #[test]
    fn writable_fragment_binds_w_and_carries_no_public_disjunct() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let f = v.writable_fragment();

        assert!(
            f.contains("$W"),
            "the write fragment must name $W, not $V: the distinct token is what \
             makes 'which array authorizes this statement' readable in the \
             fragment source rather than only at the call site"
        );
        assert!(
            !f.contains("$V"),
            "the write fragment must not name $V: {f}"
        );
        assert!(
            !f.contains("visibility"),
            "the write fragment must NOT carry a `visibility = 'public'` \
             disjunct. Public is a READ grant; carrying it here would make every \
             world-readable row writable by every authenticated principal: {f}"
        );
        assert!(f.contains("owner_group_id"), "{f}");
    }

    #[test]
    fn a_write_splice_renders_the_writable_bind_index() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let out = v.splice_write(
            "UPDATE evidence AS e SET raw_content = $2 WHERE e.id = $1 /* {WRITABLE:e} */",
            3,
        );

        assert!(out.contains("e.owner_group_id = ANY($3::uuid[])"), "{out}");
        assert!(
            !out.contains("$W"),
            "the placeholder must be replaced: {out}"
        );
        assert!(!out.contains("{alias}"), "{out}");
        assert!(!out.contains(WRITABLE_MARKER_PREFIX), "{out}");
    }

    #[test]
    fn two_write_markers_in_one_statement_share_one_bind() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
        let out = v.splice_write(
            "WITH doomed AS (SELECT id FROM evidence e WHERE e.claim_id = $1 \
               /* {WRITABLE:e} */) \
             DELETE FROM evidence ev USING doomed d WHERE ev.id = d.id \
               /* {WRITABLE:ev} */",
            2,
        );

        // The read side's N-markers-to-one-bind invariant, re-asserted for the
        // write spelling: two markers, two aliases, ONE bind index.
        assert_eq!(
            out.matches("$2::uuid[]").count(),
            2,
            "both write markers must resolve to the same bind index, or the \
             call site's single `.bind(writable)` under-supplies the \
             statement: {out}"
        );
        assert!(out.contains("e.owner_group_id"), "{out}");
        assert!(out.contains("ev.owner_group_id"), "{out}");
    }

    #[test]
    fn a_bypass_write_splice_leaves_no_bind_and_no_placeholder() {
        let lease = MaintenanceLease::new(SystemReason::PrivatizationApply);
        let v = Viewer::system(&lease);
        let out = v.splice_write(
            "DELETE FROM evidence e WHERE e.id = $1 /* {WRITABLE:e} */",
            2,
        );

        assert!(
            !out.contains('$') || out.matches('$').count() == 1,
            "a bypass write splice must add no bind of its own: {out}"
        );
        assert!(!out.contains("$2"), "no writable bind is rendered: {out}");
        assert!(!out.contains("{alias}"), "{out}");
        assert!(!out.contains(WRITABLE_MARKER_PREFIX), "{out}");
    }

    /// `expected` names a fragment of the real message, not the two-character
    /// substring `"no"` the two read-side siblings above use. `"no"` matches an
    /// unwrap on `None` and most unrelated panics, so it pins that the call
    /// panicked rather than that it panicked for the right reason. Those two are
    /// pre-existing and are left alone deliberately — retrofitting them is a
    /// separate change to code this PR does not otherwise touch.
    #[test]
    #[should_panic(expected = "splice_write called on SQL with no")]
    fn write_splicing_a_marker_free_literal_panics() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![]);
        let _ = v.splice_write("UPDATE evidence SET raw_content = $2 WHERE id = $1", 3);
    }

    #[test]
    #[should_panic(expected = "READ marker")]
    fn a_read_marker_in_a_write_splice_panics() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![]);
        // Mixing the spellings would resolve both to ONE bind index and
        // authorize the write against the READ group set.
        let _ = v.splice_write(
            "UPDATE evidence AS e SET raw_content = $2 \
             WHERE e.id = $1 /* {WRITABLE:e} */ /* {VISIBILITY:e} */",
            3,
        );
    }

    #[test]
    #[should_panic(expected = "splice_write")]
    fn a_write_marker_in_a_read_splice_panics() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![]);
        let _ = v.splice(
            "SELECT e.id FROM evidence e WHERE e.id = $1 \
             /* {VISIBILITY:e} */ /* {WRITABLE:e} */",
            2,
        );
    }

    /// A marker of the OTHER spelling must not survive a splice.
    ///
    /// The residual check is what stands between the tree and the fail-open this
    /// mechanism introduces: an unsubstituted marker is a valid SQL comment, so
    /// the statement runs unfiltered while LOOKING filtered. Both panics above
    /// are the input half; this is the output half, and it is asserted through
    /// the public API rather than on the private helper so it cannot be
    /// satisfied by a helper that is never called.
    #[test]
    fn no_marker_spelling_survives_its_own_splice() {
        let v = Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);

        let read = v.splice(
            "SELECT e.id FROM evidence e JOIN edges ed ON ed.source_id = e.id \
             WHERE e.id = $1 /* {VISIBILITY:e} */ /* {EDGE_VISIBILITY:ed} */",
            2,
        );
        for prefix in [
            VISIBILITY_MARKER_PREFIX,
            EDGE_VISIBILITY_MARKER_PREFIX,
            WRITABLE_MARKER_PREFIX,
        ] {
            assert!(!read.contains(prefix), "{prefix} survived: {read}");
        }

        let write = v.splice_write(
            "DELETE FROM evidence e WHERE e.id = $1 /* {WRITABLE:e} */",
            2,
        );
        for prefix in [
            VISIBILITY_MARKER_PREFIX,
            EDGE_VISIBILITY_MARKER_PREFIX,
            WRITABLE_MARKER_PREFIX,
        ] {
            assert!(!write.contains(prefix), "{prefix} survived: {write}");
        }
    }
}
