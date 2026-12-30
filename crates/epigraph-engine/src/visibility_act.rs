//! The two audited widening acts of migration 206 (re-stated by 215),
//! `publicize_claims` and `share_claims_with_team`, with the moved claims'
//! cached belief refolded for their new audience in the same transaction
//! (backlog 31285392; spec `docs/tenancy/share-with-team.md` section 4.6,
//! "The DS cache").
//!
//! # Why the act is not done when the definer returns
//!
//! A claim's cached belief (`claims.belief`, `plausibility`, `pignistic_prob`,
//! `mass_on_empty`, `mass_on_missing`, `classification`) is read by everyone
//! who can read the claim, so it may fold a BBA only when every source of that
//! BBA is at least as widely readable as the claim
//! ([`crate::derivation_scope::retain_for_cache`]). Both acts widen the
//! claim's audience: publicize to every reader, share from the home group to
//! a team. A value folded under the OLD tenancy can include a BBA citing
//! evidence that stays behind (a pinned row, migration 110) or an edge-factor
//! BBA from a source the new audience cannot read, and serving it leaks the
//! direction and weight of that source through the number.
//!
//! The fold runs in Rust, so the definer cannot do it (migration 114 records
//! why a definer takes cache values from its caller). These functions are the
//! ONE entry point both transports call (MCP `tools::visibility`, REST
//! `routes::claim_visibility`): the definer, then, for every moved claim,
//! [`crate::edge_factor::recompute_widened_claim_cached_belief`], whose fold of the
//! cache-owner frame admits only what the moved claim's new audience may
//! read. The owner is the frame the cache records, kept through the act and
//! not re-elected. When the owner frame has inputs and none of them is
//! admissible, the cache is vacated (the full-ignorance value) even if ANOTHER
//! frame of the claim still has an admissible input: the cached value is the
//! owner frame's old fold, and the act has just widened who is served it. (An
//! ordinary recompute vacates only when no frame has an admissible input, and
//! its owner rule puts a frame with an admissible input first.) The caller
//! commits after both, so the act and the refold commit together or not at
//! all.
//!
//! # `truth_value`
//!
//! Several writers persist `claims.truth_value` as a copy of the fold they
//! just cached (`submit_claim`, `update_with_evidence`), and a later recompute
//! of the cache leaves that copy as it was. So `truth_value` can carry the
//! same inadmissible BBA as the old cache, and readers that order or filter
//! on it (recall's fallback among them) would serve its influence to the new
//! audience (backlog 0d9dfd24). Whenever the refold writes the cache, the act
//! therefore sets `truth_value` to the refolded BetP in the same transaction
//! (`ClaimRepository::mirror_refolded_cache_into_truth_conn`, which states
//! the claims it leaves alone). A copy is not told apart from an authored
//! value: an authored confidence (`memorize`) is replaced by the admissible
//! fold, which still contains the author's own seed BBA. (The value a claim
//! was created with stays in its `claim.created` event; the act does not read
//! it.) Workflow, step and
//! procedural claims are written too: `report_workflow_outcome` persists the
//! same fold copy, and an outcome track kept without a BBA (the REST outcome
//! route) is derived from reports the new audience may not read. Only a
//! value at the deprecation marker (0.05) is kept, current or not: it is a
//! retirement or a step's soft delete written before migration 364 (a 364
//! `delete_step` writes no truth), not a fold, and carries no input.
//!
//! # The claims downstream
//!
//! A moved claim's outgoing edges hold BBAs on other claims, derived from the
//! value its cache had before the act. The act derives them anew from the
//! refolded value and refolds the claims that hold them, and follows each one
//! whose cache changed the same way
//! ([`crate::retraction_cascade::cascade_after_widening`], which says how the
//! walk ends). A claim downstream that the caller cannot write or read is left
//! as it was for the maintenance replay to finish, normally within two
//! minutes; the act's answer does not mention it. All claims the walk may
//! touch are locked in id order, then their edges, before the act updates any.
//! A share's definer also locks the claims next to the moved ones (migration
//! 479), so for a share the two sets are locked together, in one statement.
//!
//! What feeds a moved claim may have been moved by another act too, whose
//! follow-up is still to come. The act then derives the BBA of that edge anew
//! from what the feeding claim shows now, and refolds
//! (`epigraph_db::repos::admin_cascade::unfollowed_feeders`, migration 555). It
//! asks again after its walk, since the other act can commit meanwhile. If it
//! cannot derive such a BBA of a moved claim, it fails and changes nothing.
//!
//! # Scoped beliefs
//!
//! Migration 215 deletes a moved claim's `ds_combined_beliefs` and
//! `ds_bayesian_divergence` rows as folded for the old audience. The act then
//! writes the claim's `ds_combined_beliefs` rows afresh, at the keys it had
//! before the act and for the new audience
//! ([`crate::scoped_belief::refresh_scoped_beliefs`]: `global`,
//! `perspective` and `community` scopes, each best-effort under its own
//! savepoint as the REST route writes them), so a scoped read right after the
//! act finds a value (backlog 4d8df0cf). A key with nothing admissible left
//! gets no row. A community row is the fold of its member perspectives'
//! admissible BBAs, the members read on the act's own transaction and locked
//! before the act deletes the old rows, so a member that leaves meanwhile waits
//! for the act and then clears what counted it (migration 488). A
//! `perspective` or `community` row is written only when its scope is at
//! least as widely readable as the claim after the act (public, or owned by
//! a non-public claim's new owner group): the row takes the claim's tenancy,
//! so a row keyed by a private scope would show the new audience that scope,
//! its id and its fold.
//!
//! # The Beta track
//!
//! The claim's Beta-Bernoulli track (`claims.beta_alpha` / `beta_beta`) is
//! read by everyone who can read the claim, and its posterior is what the
//! claim's next live evidence write returns to its writer and records in a
//! `ds_bayesian_divergence` row. It was accumulated from every BBA the OLD
//! audience could read, so it can count a BBA citing evidence that stays
//! behind (backlog 6e4ff46e). The act therefore rebuilds it for every moved
//! claim, in the same transaction: back to the `Beta(1, 1)` prior, then every
//! BBA a live writer counts that may enter the claim's cache under its new
//! tenancy, oldest first
//! ([`crate::ds_divergence::rebuild_beta_track`], which states where the
//! rebuilt track differs from the live count). A moved claim with nothing
//! admissible to count is back at the prior, so its next live write is a cold
//! start and records no divergence row.
//!
//! # The VOI score
//!
//! A hypothesis keeps the score computed when it was created, for the readers
//! it was created for (`properties.voi_score`). A moved claim has other
//! readers, so the act removes the score
//! (`HypothesisRepository::clear_voi_scores_conn`). It is not recomputed: only
//! a create computes it.
//!
//! # An operated agent is refused in the definer (migration 242)
//!
//! Neither act runs on an operated agent's own authority (share-with-team
//! spec ruling R1, backlog ecd842bf): when the session principal belongs to
//! another agent (`epigraph_human_of(principal, false)`: a live or retired
//! operator link, or a client allowance), 242's definers classify every
//! readable claim `refused_not_human` and the call changes nothing,
//! whatever memberships the agent holds itself. Its human makes the same
//! call. That is the definer's decision, not this module's: both transports
//! reach it through these functions, and a caller that skipped them would
//! still meet it.
//!
//! # The revert of a privatization plan
//!
//! A plan's revert gives claims back to the readers they had before it
//! (`epigraph_jobs::privatization`), so it is a widening act too, on the
//! maintenance connection: [`before_plan_revert`] and [`after_plan_revert`] do
//! around its tenancy write what the two acts do around their definer. Each
//! batch leaves an audit row that the maintenance replay follows up
//! (`epigraph_db::repos::admin_cascade::EVENT_PLAN_REVERTED`).
//!
//! Its readers are not new, which decides two things the acts do otherwise:
//!
//! * A claim whose cached belief was not written while the plan held it
//!   (`admin_cascade::unchanged_while_held`) goes back with it, unjudged, and
//!   the BBAs its edges give stay. It is the value those readers were served
//!   before the plan, so it carries nothing added since. A plan whose claims
//!   nobody touched is so undone exactly, whichever batch each claim is in and
//!   also where claims feed each other in a cycle.
//! * A claim of the plan is fed by claims that a later batch gives back. That
//!   batch refolds it like any claim downstream, and its `truth_value` follows
//!   if it still showed the cache.
//!
//! A compound whose cache was written while the plan held it is judged in its
//! own batch, by what is readable then: fed by a claim of a later batch, it goes
//! to full ignorance, and stays there until evidence is added.
//!
//! # The operator commands
//!
//! `restrict-claims`, `regroup-claims` and their reversal (`reown-reverse`) move
//! claims on the maintenance connection, batch by batch. [`lock_operator_move`],
//! [`before_operator_move`] and [`after_operator_move`] go around each batch's
//! tenancy write, in its transaction. A command can take readers away as well as
//! add some, so it can touch the belief of a claim that did not move: a public
//! claim fed by one that is restricted may no longer count it.
//!
//! What is refolded is therefore decided by what each claim may count, before
//! and after the write, for the moved claims and the claims their edges give a
//! BBA:
//!
//! * a claim that may count other BBAs than before is refolded from those it may
//!   count now, whichever way the difference goes;
//! * a claim that may count the same ones keeps its cache, unless it has new
//!   readers and the cache is no fold of them. One given back by a reversal, not
//!   written since the act, is what those readers had, and stays;
//! * a compound has no fold of its own to go back to. Its cache goes to full
//!   ignorance when it was a fold that counted a BBA it may not count now, or is
//!   no fold its new readers may be served; else it stays.
//!
//! With a refolded cache go the claim's scoped folds and its divergence records,
//! and a moved claim's Beta track (which counts no edge's BBA, so a claim that did
//! not move keeps its own). Its `truth_value` follows only where it showed the cache
//! before: one set by hand stays. A claim a regroup hands to another group loses
//! its VOI score, which its reversal does not bring back.
//!
//! ## When
//!
//! The batch holds table locks that every writer of a link waits for, and such a
//! writer locks the claim its link feeds. So the batch locks no claim but its own,
//! and refolds only what cannot wait: a moved claim that gained readers and shows
//! what they may not be served. It records the other claims to refold
//! (`epigraph_db::repos::admin_cascade::EVENT_OPERATOR_MOVED`), commits, and the
//! command refolds them, and the claims downstream of them, in transactions of
//! their own that lock no table
//! ([`crate::admin_cascade::follow_operator_move`]). Until that one commits a
//! claim that did not move keeps the number it shows. A moved claim that gained
//! readers does not wait for it, nor for the follow-up of an earlier batch or act,
//! which may have given up or died: where one of the claims that feed it is still
//! to be followed, the batch derives the BBA of that edge anew from what the
//! feeding claim shows now, and refolds
//! (`epigraph_db::repos::admin_cascade::unfollowed_feeders_if_defined`). It locks the claims
//! it moves for that and none that they feed. What the command cannot finish, or does not get to, the maintenance
//! replay does from the same record, normally within two minutes.
//!
//! # Fail closed when the session cannot write the moved claim
//!
//! The refold writes `claims` on the caller's stamped session, under row
//! security. If the session cannot write a moved claim after the move, the
//! refold would silently match nothing and the stale value would be served to
//! the new audience. Every moved claim must therefore be in the session's
//! writable groups; if one is not, the act is refused
//! ([`RefusalKind::Authority`]) and, because the caller then drops the
//! transaction, nothing is changed.
//!
//! Under 215 this was reachable: a share admitted a target team the caller
//! wrote only through its live human (`epigraph_writable_teams`
//! `via = 'operator'`), which the caller's own stamp does not carry. Under 242
//! the operated caller is refused first and share admits `via = 'own'` only,
//! so no shipped path reaches the check; it stays as a backstop against a
//! future definer that admits a target the session does not write.
//!
//! # What is not refolded here (residuals)
//!
//! * A cache the act cannot refold (a claim with no cache-owner frame, or one
//!   whose owner frame holds nothing the new audience may read) is judged
//!   (`edge_factor::recompute_widened_claim_cached_belief`). It is kept only
//!   when it equals a fold of what the new audience may read; any other is
//!   vacated to the explicit vacuous value, and `truth_value` follows it to
//!   0.5 (backlogs 0d9dfd24, 34ce3bac). That includes a value a propagation
//!   wrote and one written before caches recorded their frame: nothing stored
//!   says what fed them. It is not refolded: a compound's belief is a query
//!   over its leaves.
//! * A claim whose owner frame has only inadmissible rows while ANOTHER frame
//!   still has an admissible one is vacated, not refolded from that other
//!   frame: the act keeps the recorded owner
//!   (`MassFunctionRepository::cache_owner_frame_keeping_recorded`). The
//!   claim's next ordinary recompute hands the cache to that other frame
//!   (the admissible-first owner rule, backlog 8d720490 (1)).
//! * `claims.truth_value` follows the cache where the act wrote it, or found it
//!   to be a fold of what the new audience may read, an ingest template's
//!   included. An authored value is replaced there too: the claim's row does
//!   not tell it from a copy of an input since deleted, or out of the caller's
//!   sight. The value a claim was created with is in its `claim.created`
//!   event, so one replaced here can be recovered where that event exists. A
//!   claim with no cache keeps its `truth_value`: there is no value to take. A
//!   claim at the deprecation marker keeps it (see "`truth_value`").
//! * Downstream of a moved claim, until the maintenance replay has run: a claim
//!   the caller could not repair serves its earlier value, and a claim's stored
//!   scoped rows and divergence records are those of its earlier inputs. A
//!   downstream claim's `truth_value` is left as it was, as every edge write
//!   leaves it.
//! * Claims moved by 206 before this ran keep the value folded then. Claims
//!   moved before the Beta-track rebuild existed keep the track they carried
//!   (see "The Beta track") until an operator runs the one-off
//!   [`rebuild_moved_beta_tracks`] (the `rebuild_moved_beta_tracks` binary):
//!   the act rebuilds only the claims it moves.
//! * A live evidence write racing the act. The act locks each claim row
//!   `FOR NO KEY UPDATE`, which does not block the evidence write's
//!   foreign-key check, so its `mass_functions` row can be stamped with the
//!   claim's OLD tenancy and its track increment then wait for the act and
//!   land on the rebuilt track: one inadmissible increment served to the new
//!   audience. The cache refold has the same window. The next act on the
//!   claim, or [`rebuild_moved_beta_tracks`] (which locks `FOR UPDATE`),
//!   clears it.
//! * A `community` scoped row of a community with a mass override on the
//!   row's frame, or of one the caller does not read, is not written afresh:
//!   the REST route stores the override there, the community's own frame-wide
//!   masses rather than a fold of the claim's evidence, and the act does not
//!   carry it to the new audience. It stays absent until the next computation
//!   that stores it. Neither is a `perspective` or `community` row whose
//!   scope the claim's new readers may not read (see "Scoped beliefs").
//! * `ds_bayesian_divergence` rows are not written afresh. A row records one
//!   evidence write (the BetP after it against the posterior after it), and
//!   the act is not one; the claim's next live evidence write records its row
//!   against the rebuilt track (see "The Beta track").
//!
//! # Selections and dry runs (backlog 02d9e9a1)
//!
//! Besides an explicit id list, either act takes a [`Selection`]: a root
//! claim, the edge types to follow (default `decomposes_to` and `supports`),
//! a direction (default `outgoing`) and a depth (default 3, at most 10).
//! [`plan`] walks it on the caller's own stamped connection, through
//! [`EdgeRepository::claim_neighbors_for_selection`] (the caller's viewer:
//! a claim or edge the caller cannot read is never followed or named), and
//! asks the act's own definer how it would classify every claim it reaches
//! ([`ClaimRepository::preview_publicize_conn`] /
//! [`ClaimRepository::preview_share_with_team_conn`], which never act). So the
//! walk decides nothing about authority: a claim the definer would move joins
//! the plan and the walk goes on from it (for publicize, an `already_public`
//! claim too); any other claim is a BOUNDARY, reported with the definer's
//! reason and not walked through, and so is a superseded claim
//! (`not_current`). Boundaries are reported, never moved.
//!
//! [`act`] then hands the planned claims to [`publicize_claims`] /
//! [`share_claims_with_team`] unchanged: the same definer, the same cascade
//! per claim, the same refold, all or nothing, one audit row naming every
//! moved id. A plan over [`MAX_ACT_CLAIMS`] claims, or a walk that reaches
//! more than [`MAX_WALK_CLAIMS`] claims in all, is refused whole. A root the
//! caller cannot read answers as a missing claim, exactly as the id form
//! does. `dry_run` returns the plan and changes nothing (the previews roll
//! back to a savepoint, and the transports drop the transaction). When the
//! act would run, the dry run also runs it once inside a savepoint it rolls
//! back, and reports what it did to the planned claims' edges and evidence
//! ([`PlanEffects`]: edges widened or kept as narrow, evidence moved or kept
//! behind), an edge only when the caller can read both of its ends. The act may
//! change others too, which every such preview says.
//!
//! The effects name no group the caller is not in. They cover only the
//! claims the act would MOVE (`publicize` / `share`), never an
//! `already_public` claim the walk passed through (someone else's public
//! claim is no business of this act's report), and every stored
//! `owner_group_id` / `co_owner_group_id` outside the caller's own groups is
//! withheld (`null`, with `*_withheld: true`): no claim read surface returns
//! another group's id, and a dry run must not be one. For an elevated
//! session "the caller's own groups" are its writable groups only. With no
//! claim to move, the dry run runs no trial and its effects are empty.
//!
//! A selection follows no workflow link. A whole workflow has its own target
//! (below).
//!
//! # Workflows (migration 524, backlogs 159c1462 and b40a1dfc)
//!
//! A hierarchical plan is a `workflows` row, its `executes` edges and the
//! claims they name, and the row moves with the claims:
//!
//! * a share by ids or by selection that leaves the team able to read ALL of a
//!   plan (every generation, every version of its steps) moves the plan's rows
//!   too. One that covers only part of a plan leaves the rows where they are,
//!   and says which plan and what is still behind ([`ActReport::workflows`]);
//! * [`ActTarget::Workflow`] names the workflow instead: the plan claims are
//!   found from it, and the act is refused whole unless the rows move. It also
//!   moves the rows of a plan whose claims were shared before the rows
//!   followed them (nothing is left to move but the rows);
//! * [`narrow_claims`] `to: private` takes the rows back with the claims.
//!
//! The rows' edges, execution records and outcome reports follow them by
//! trigger (368, 240, 363), except the records their reporter owns. An
//! [`ActTarget::Workflow`] also takes the level-3 operation atoms that only
//! this workflow uses. An atom is one claim for every plan and document with
//! its text, so one that something else uses stays, as does one the caller may
//! not share: the plan lists them ([`PlannedWorkflow::operation_atoms_left`]),
//! and they do not hold the workflow back. The same goes for each other version
//! of an atom. A use counts when the caller can read it. A share by ids takes
//! the atoms it names.
//!
//! # Publishing a workflow (migration 568)
//!
//! A publicize of plan claims leaves the workflow's rows in their group and
//! lists them as `refused_not_named`: a row carries the plan's name and goal,
//! and other people's outcome reports go with it. The caller publishes them by
//! naming the workflow ([`publicize_with_workflows`]). Then the claims become
//! public first, and the definer publishes each named lineage whole, once every
//! plan claim the caller reads is public, or the act is refused whole. An
//! operation atom that is not public does not hold it back. The rows' links
//! between public ends become public with them. No user act makes a published
//! row private again.
//!
//! A step added while a plan is shared waits for its rows, and lands in the
//! group the plan is in then.
//!
//! # Lock order
//!
//! A share takes its locks in one order, whatever it names:
//!
//! 1. its home group's lock ([`ClaimRepository::lock_share_home_group_conn`]),
//!    when it takes saved revisions along, as a workflow's share always does.
//!    Such shares from one home group run one at a time;
//! 2. the rows of every workflow it concerns, all generations, in id order and
//!    in one pass: the named workflow's, and those whose plans hold a claim it
//!    takes. Every plan edit, and an ingest that adds a generation, takes them
//!    before its claims too, and so does a writer of a link to or from a workflow
//!    (544). The act asks for them in short turns, for at most 5 s (545);
//! 3. the claims, in id order (for a share, 479's one statement);
//! 4. their edges;
//! 5. the membership of the communities the claims have a stored belief for,
//!    in id order ([`scoped_belief::lock_community_scopes`]), before those rows
//!    are deleted. Every widening act takes 3 to 5 in this order.
//!
//! A narrowing takes 2, then its claims. What a share finds only later (a
//! workflow that came to hold one of its claims, a claim that joined a plan) is
//! never waited for: the definer takes it if it is free, or the act is refused
//! with a request to retry.
//!
//! # Saved revisions (migration 456, ruling R9)
//!
//! A share takes each claim's saved revisions along (`hull`, the front ends'
//! default): the definer finds and moves the ones private to the same home
//! group, and answers them with the claim each belongs to. A selection still
//! stops at a superseded claim it REACHES over an edge; a revision comes with
//! its claim, not by an edge. A claim whose revision may not move is a
//! boundary (`because_of_revision`). Publicize takes no revision along. Both
//! acts report the revisions the caller reads that the new audience will not
//! (`revisions_left_behind`), and [`narrow_claims`] those still with the
//! wider one.
//!
//! # Taking an act back
//!
//! The answer carries the `narrow_claims` call that reverses the act
//! ([`Undo`]), in the preview too: every moved claim, whoever wrote it, since
//! the undo window belongs to the person who acted (ruling R12).
//!
//! # Narrowing (migration 396, backlog c83619e4)
//!
//! [`narrow_claims`] is the inverse act: a PERSON takes their OWN claims
//! back from public to their group (`to: group`), or from a team to their
//! home group (`to: private`). The definer (`epigraph_narrow_claims`) admits
//! it only when the act removes no current reader (`readers_losing = 0`) or
//! when it falls inside the undo window of the caller's own publicize or
//! share of those claims, and nobody outside the narrower audience has built
//! on them since (R8). A link written while the narrowing waits for its locks
//! does not count: it is narrowed with the claims, and the next request finds
//! it (545). The window alone also admits a claim someone else
//! wrote, while the caller's act is still the latest (migration 455); every
//! other narrowing is refused with `SHR11` and stays an operator act
//! (`docs/tenancy/share-with-team.md` section 4.5). Taking back a share or a
//! publicize asks for the registered person's own sign-in, as the act did. The
//! claim-derived rows follow the claim through the propagation trigger; the
//! definer re-meets the edges on the claims' evidence, never widening one.
//!
//! The author records that a publicize or share had opened go back with the
//! claims, so the names it had shown are hidden again (migration 516), unless
//! something else still names them to that audience, such as another public (or
//! team) claim. [`NarrowReport::authors`] lists them. A document that the act had
//! opened with the claims goes back first (migration 570), unless something
//! outside the group relies on it; [`NarrowReport::documents`] lists it. A front end's dry run is
//! [`NarrowRun::Rehearsal`]: the same narrowing without its lock on every
//! edge write, rolled back.
//!
//! Nothing is refolded after it. For `to: group` (public to the owning group)
//! a cached belief, scoped fold or Beta track built for the wider audience
//! admits only what that audience reads, so it leaks nothing to the narrower
//! one. (It may under-use evidence the narrower audience could now admit; the
//! claim's next ordinary recompute folds it.) `to: private` (team to home) is
//! not a pure narrowing of every row: the home group's readers need not be a
//! subset of the team's, so a team-stamped row the claim carries home that the
//! person did not write (a teammate's evidence or trace, a fold over them)
//! becomes readable to a home reader outside the team
//! (`docs/tenancy/share-with-team.md` section 4.5).

use std::collections::{BTreeSet, HashMap, HashSet};

use epigraph_db::errors::RefusalKind;
use epigraph_db::repos::admin_cascade;
use epigraph_db::repos::claim_role;
use epigraph_db::repos::derivation_scope::DerivationScopeRepository;
use epigraph_db::{
    AuthorOutcome, ClaimRepository, DbError, DivergenceRepository, DocumentOutcome, EdgeRepository,
    EvidenceRepository, ExperimentRepository, HypothesisRepository, PublishedExperiment,
    ScopedBeliefRepository, VisibilityActOutcome, WorkflowRepository, WorkflowRowOutcome,
};
pub use epigraph_db::{NarrowOutcome, NarrowRun, NarrowTo};
use uuid::Uuid;

use crate::retraction_cascade::{self, Downstream, ShareToLock, WideningWalk};
use crate::scoped_belief::{self, ScopeKey};

/// Why [`publicize_claims`] or [`share_claims_with_team`] did not complete.
#[derive(Debug, thiserror::Error)]
pub enum VisibilityActError {
    /// The definer refused or failed, or the session cannot write a moved
    /// claim (a [`DbError::Refused`]). Map it as the transport maps any
    /// visibility refusal.
    #[error(transparent)]
    Db(DbError),
    /// The refold of a moved claim's cached belief, or the rebuild of its
    /// Beta track, failed. The act must not commit.
    #[error("cached belief recompute after the act: {0}")]
    Cache(String),
}

impl From<DbError> for VisibilityActError {
    /// A deadlock anywhere in the act is a refusal that asks for a retry
    /// ([`epigraph_db::repos::claim_visibility::deadlock_as_retry`]).
    fn from(e: DbError) -> Self {
        Self::Db(epigraph_db::repos::claim_visibility::deadlock_as_retry(e))
    }
}

/// A failed refold. The recompute reports its database errors as text, so a
/// deadlock there is known by PostgreSQL's own words for it.
fn refold_error(message: String) -> VisibilityActError {
    if message.contains("deadlock detected") {
        VisibilityActError::Db(epigraph_db::repos::claim_visibility::deadlock_refusal())
    } else {
        VisibilityActError::Cache(message)
    }
}

/// `publicize_claims` (migration 215 section 4), then the refold of every
/// claim it publicized. See the module doc.
///
/// # Errors
/// [`VisibilityActError::Db`] for every refusal of the act (nothing changed),
/// [`VisibilityActError::Cache`] when a refold fails. On either, the caller
/// must drop the transaction.
pub async fn publicize_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    reason: &str,
) -> Result<Vec<VisibilityActOutcome>, VisibilityActError> {
    let reach = reach_of(&mut *conn, viewer, claim_ids, None).await?;
    let scoped = scoped_keys(&mut *conn, viewer, claim_ids).await?;
    let outcomes = ClaimRepository::publicize_conn(&mut *conn, claim_ids, reason).await?;
    refold_moved(
        &mut *conn,
        viewer,
        "publicize_claims",
        &outcomes,
        "publicized",
        &scoped,
        &reach,
    )
    .await?;
    Ok(outcomes)
}

/// `share_claims_with_team` (migration 215 section 5), then the refold of
/// every claim it shared, the saved revisions it took along (`hull`,
/// migration 456) included, then the rows of the workflows whose plan the team
/// can now read whole. With `workflow`, that workflow's rows must move (or be
/// there already), and `claim_ids` may be empty; the versions of its operation
/// atoms that something else uses stay ([`NamedWorkflow::versions_left`]). See
/// the module doc.
///
/// # Errors
/// As [`publicize_claims`]; a `workflow` that may not move is refused as
/// [`epigraph_db::workflow_refusal`] words it.
pub async fn share_claims_with_team(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    group_id: Uuid,
    reason: &str,
    hull: bool,
    workflow: Option<NamedWorkflow<'_>>,
) -> Result<Applied, VisibilityActError> {
    let named = workflow.map(|w| w.id);
    let stay = workflow.map_or(&[][..], |w| w.versions_left);
    // Module doc, "Lock order". A share that names a workflow comes here with
    // the first two locks held (`lock_workflow_share`), so it only reads which
    // workflows it concerns; one that came to share a claim since then is not
    // waited for: the rows' definer takes its row or asks for a retry.
    //
    // The scoped keys are read before the act deletes the rows, so the
    // revisions it will take along are asked for first.
    let mut revision_of: HashMap<Uuid, Uuid> = HashMap::new();
    let taken: Vec<Uuid> = if hull {
        ClaimRepository::lock_share_home_group_conn(&mut *conn).await?;
        let mut whole = claims_taken(&mut *conn, claim_ids, group_id).await?;
        if !stay.is_empty() {
            if let Some(refused) = epigraph_db::preview_refusal("share_claims_with_team", &whole) {
                return Err(refused.into());
            }
        }
        whole.retain(|o| !stay.contains(&o.claim_id));
        revision_of.extend(
            whole
                .iter()
                .filter_map(|o| Some((o.claim_id, o.revision_of?))),
        );
        whole.into_iter().map(|o| o.claim_id).collect()
    } else {
        claim_ids.to_vec()
    };
    let plans = plans_concerned(&mut *conn, viewer, &taken, named.as_slice()).await?;
    if workflow.is_none() {
        lock_plans(&mut *conn, &plans).await?;
    }
    let mut applied = Applied::default();
    if !claim_ids.is_empty() {
        let share = ShareToLock {
            claim_ids,
            group_id,
            hull,
        };
        let reach = reach_of(&mut *conn, viewer, &taken, Some(share)).await?;
        let scoped = scoped_keys(&mut *conn, viewer, &taken).await?;
        // The definer takes every revision along or none. So that some stay, it
        // is handed the others by id, and the answer says which claim each
        // belongs to, as the definer does for those it finds.
        let (ids, hull) = if stay.is_empty() {
            (claim_ids, hull)
        } else {
            (&taken[..], false)
        };
        applied.results =
            ClaimRepository::share_with_team_conn(&mut *conn, ids, group_id, reason, hull).await?;
        for o in &mut applied.results {
            o.revision_of = o
                .revision_of
                .or_else(|| revision_of.get(&o.claim_id).copied());
        }
        refold_moved(
            &mut *conn,
            viewer,
            "share_claims_with_team",
            &applied.results,
            "shared",
            &scoped,
            &reach,
        )
        .await?;
    }
    if !plans.is_empty() {
        let mut rows =
            WorkflowRepository::share_rows_conn(&mut *conn, &plans, group_id, reason).await?;
        WorkflowRepository::name_reports_by_others(&mut *conn, viewer, &mut rows).await?;
        applied.workflows = reported_rows("share_claims_with_team", rows, named.as_slice())?;
    }
    Ok(applied)
}

/// The workflow a share names ([`share_claims_with_team`]).
#[derive(Debug, Clone, Copy)]
pub struct NamedWorkflow<'a> {
    /// Any generation of it.
    pub id: Uuid,
    /// Versions of its operation atoms that stay: something else uses them, as
    /// [`plan`] found.
    pub versions_left: &'a [Uuid],
}

/// What an act that ran did.
#[derive(Debug, Clone, Default)]
pub struct Applied {
    /// The definer's per-claim outcomes.
    pub results: Vec<VisibilityActOutcome>,
    /// What happened to the authors ([`ActReport::authors`]).
    pub authors: Vec<AuthorOutcome>,
    /// The generations of the workflows the act named or touched the plans of:
    /// the rows that moved, and those that stayed with the reason.
    pub workflows: Vec<WorkflowRowOutcome>,
}

/// Take the locks of a share that names `workflow`, before its plan is read,
/// so that no step joins the plan in between: the home group's, then the rows
/// of every workflow the act will concern, in one id order. That is the named
/// one's lineage and the others whose plans hold the claims it would take,
/// which are asked for here only to know those others. (An operation atom puts
/// no other workflow in the act, so the ones it takes are not asked about.) A workflow the caller
/// cannot read, or a plan over the cap, is refused by [`plan`] later.
async fn lock_workflow_share(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow: Uuid,
    group_id: Uuid,
) -> Result<(), VisibilityActError> {
    ClaimRepository::lock_share_home_group_conn(&mut *conn).await?;
    let claims = WorkflowRepository::plan_to_share(&mut *conn, viewer, workflow, group_id)
        .await?
        .map(|p| p.claims)
        .unwrap_or_default();
    let taken = if claims.len() > MAX_ACT_CLAIMS {
        Vec::new()
    } else {
        claims_taken(&mut *conn, &claims, group_id)
            .await?
            .into_iter()
            .map(|o| o.claim_id)
            .collect()
    };
    let plans = plans_concerned(&mut *conn, viewer, &taken, &[workflow]).await?;
    lock_plans(&mut *conn, &plans).await
}

/// `claim_ids` and the saved revisions a share takes along with them, as the
/// share's definer answers without acting. An id it does not find is left out.
async fn claims_taken(
    conn: &mut sqlx::PgConnection,
    claim_ids: &[Uuid],
    group_id: Uuid,
) -> Result<Vec<VisibilityActOutcome>, VisibilityActError> {
    if claim_ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(
        ClaimRepository::preview_share_with_team_conn(&mut *conn, claim_ids, group_id, true)
            .await?
            .into_iter()
            .filter(|o| o.outcome != "not_found")
            .collect(),
    )
}

/// The workflows an act on `claim_ids` concerns: the ones whose plan includes
/// one of them, and `named`.
async fn plans_concerned(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    named: &[Uuid],
) -> Result<Vec<Uuid>, VisibilityActError> {
    let mut plans = if claim_ids.is_empty() {
        Vec::new()
    } else {
        WorkflowRepository::plans_over_claims(&mut *conn, viewer, claim_ids).await?
    };
    for id in named {
        if !plans.contains(id) {
            plans.push(*id);
        }
    }
    Ok(plans)
}

/// Lock every generation's row of the lineages of `plans`, in one id order:
/// before the act locks a claim, as `add_step`, `evolve_step` and
/// `delete_step` do. An act calls it once (module doc, "Lock order").
async fn lock_plans(
    conn: &mut sqlx::PgConnection,
    plans: &[Uuid],
) -> Result<(), VisibilityActError> {
    if !plans.is_empty() {
        WorkflowRepository::lock_lineages_for_audience_change(&mut *conn, plans).await?;
    }
    Ok(())
}

/// The definer's rows as the act reports them. A lineage the call NAMED must
/// be where the act wanted it, whole, or the act is refused; of the others,
/// the ones that needed nothing are left out.
fn reported_rows(
    act: &str,
    rows: Vec<WorkflowRowOutcome>,
    named: &[Uuid],
) -> Result<Vec<WorkflowRowOutcome>, VisibilityActError> {
    let lineages: HashSet<Option<String>> = rows
        .iter()
        .filter(|r| named.contains(&r.workflow_id))
        .map(|r| r.canonical_name.clone())
        .collect();
    let (asked, met): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|r| lineages.contains(&r.canonical_name));
    if let Some(refused) = epigraph_db::workflow_refusal(act, &asked) {
        return Err(refused.into());
    }
    Ok(asked
        .into_iter()
        .chain(
            met.into_iter()
                .filter(|r| r.outcome != "already_there" && r.outcome != "not_found"),
        )
        .collect())
}

/// `narrow_claims` (migrations 396 and 455): the caller's own claims, or those
/// the caller's own act moved, back to their
/// group (`NarrowTo::Group`) or to its home group (`NarrowTo::Private`), on
/// the caller's stamped transaction. See the module doc, "Narrowing".
///
/// With [`NarrowTo::Private`] the rows of the workflows whose plan the claims
/// belong to go home with them when the caller's own share moved them and the
/// whole plan is home (module doc, "Workflows"); others are reported where
/// they are. A public row stays public with either `to`, and is reported.
/// The workflows in `workflow_ids` MUST go home, or nothing does; with some,
/// `claim_ids` may be empty.
///
/// # Errors
/// [`VisibilityActError::Db`] for every refusal (nothing changed): `SHR11`
/// when current readers would lose the claim outside the undo window, `SHR13`
/// when it was built on inside it, and the act's other refusals. The caller
/// must drop the transaction on any error.
///
/// `own_sign_in` is whether the request is the person's own
/// (`AuthContext::is_persons_own_token`; no token is not one). The definer
/// decides which narrowings take back a share or a publicize; without it such
/// a one is refused here, as the act it reverses would be. The rest pass.
///
/// After a [`NarrowRun::Rehearsal`] the caller must roll the transaction back.
pub async fn narrow_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    to: NarrowTo,
    run: NarrowRun<'_>,
    own_sign_in: bool,
    workflow_ids: &[Uuid],
) -> Result<NarrowReport, VisibilityActError> {
    if !workflow_ids.is_empty() {
        if to != NarrowTo::Private {
            return Err(DbError::Refused {
                kind: RefusalKind::Input,
                message: "narrow_claims: refused, and nothing was changed: workflow_ids goes with \
                          to: \"private\" (a workflow is taken back from a team; none is \
                          published here)"
                    .to_string(),
            }
            .into());
        }
        if !own_sign_in {
            return Err(epigraph_db::workflow_undo_needs_own_sign_in().into());
        }
    }
    let plans = if to == NarrowTo::Private {
        let plans = plans_concerned(&mut *conn, viewer, claim_ids, workflow_ids).await?;
        // Before the first wait: a link that lands during it does not refuse.
        ClaimRepository::note_links_before_take_back_conn(&mut *conn, claim_ids, &plans).await?;
        lock_plans(&mut *conn, &plans).await?;
        plans
    } else {
        // The definer reads the links itself, before the only wait there is.
        Vec::new()
    };
    let results = if claim_ids.is_empty() && !workflow_ids.is_empty() {
        Vec::new()
    } else {
        match ClaimRepository::narrow_conn(&mut *conn, claim_ids, to, run).await {
            Ok(results) => results,
            Err(e) if workflow_ids.is_empty() => return Err(e.into()),
            Err(e) => return Err(say_atoms_may_stay(&mut *conn, viewer, claim_ids, e).await),
        }
    };
    if !own_sign_in {
        if let Some(refused) =
            epigraph_db::repos::claim_visibility::undo_needs_own_sign_in(&results)
        {
            return Err(refused.into());
        }
    }
    // A workflow goes home only as the undo of a share, which asks for the
    // person's own sign-in; without it the claims move, the rows stay, and
    // the answer lists them.
    let narrowed: Vec<Uuid> = results.iter().map(|o| o.claim_id).collect();
    let mut workflows = if plans.is_empty() {
        Vec::new()
    } else if !own_sign_in {
        WorkflowRepository::rows_apart_from_claims(&mut *conn, viewer, &plans, &narrowed).await?
    } else {
        let rows =
            WorkflowRepository::return_rows_conn(&mut *conn, &plans, run.audited_reason()).await?;
        reported_rows("narrow_claims", rows, workflow_ids)?
    };
    // A public row goes back with no narrowing, whichever claims left it.
    let over = plans_concerned(&mut *conn, viewer, &narrowed, workflow_ids).await?;
    if !over.is_empty() {
        let public = WorkflowRepository::rows_still_public(&mut *conn, viewer, &over).await?;
        workflows.retain(|w| !public.iter().any(|p| p.workflow_id == w.workflow_id));
        workflows.extend(public);
    }
    let revisions_left_behind =
        ClaimRepository::revisions_apart_conn(&mut *conn, viewer, &narrowed, false).await?;
    let authors = ClaimRepository::narrowed_author_outcomes_conn(&mut *conn).await?;
    let documents = ClaimRepository::narrowed_document_outcomes_conn(&mut *conn).await?;
    Ok(NarrowReport {
        results,
        workflows,
        revisions_left_behind,
        authors,
        documents,
    })
}

/// The refusal `e` of taking a workflow's claims back, with what it does not
/// say: a workflow goes home without its operation atoms, so one that the
/// refusal names can be left out of the call.
async fn say_atoms_may_stay(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    e: DbError,
) -> VisibilityActError {
    let DbError::Refused { kind, message } = e else {
        return e.into();
    };
    // Only a refusal of claims names any. One that ended the transaction does
    // not, and nothing more can be asked after it.
    let refused: Vec<Uuid> = claim_ids
        .iter()
        .copied()
        .filter(|id| message.contains(&id.to_string()))
        .collect();
    let atoms = if refused.is_empty() {
        Vec::new()
    } else {
        match WorkflowRepository::operation_atoms_among(&mut *conn, viewer, &refused).await {
            Ok(atoms) => atoms,
            Err(e) => return e.into(),
        }
    };
    let message = if atoms.is_empty() {
        message
    } else {
        let ids: Vec<String> = atoms.iter().map(Uuid::to_string).collect();
        format!(
            "{message}. The workflow does not need its operation atoms to go home: leave {} out \
             of claim_ids, and they stay with the team",
            ids.join(", ")
        )
    };
    DbError::Refused { kind, message }.into()
}

/// [`narrow_claims`]'s answer.
#[derive(Debug, Clone)]
pub struct NarrowReport {
    /// The definer's per-claim outcomes.
    pub results: Vec<NarrowOutcome>,
    /// Saved revisions of the narrowed claims, among those the caller reads,
    /// that are still with the wider audience.
    pub revisions_left_behind: Vec<Uuid>,
    /// The workflows the claims belong to (or the call named): the rows that
    /// went home, those that stayed with the team and why, and those that stay
    /// public (`refused_stays_public`).
    pub workflows: Vec<WorkflowRowOutcome>,
    /// The author records an act had opened with these claims: `hidden`, or
    /// `kept` with why (migration 516).
    pub authors: Vec<AuthorOutcome>,
    /// The documents an act had opened with these claims: `returned`, or
    /// `kept` with why (migration 570).
    pub documents: Vec<DocumentOutcome>,
}

/// The `ds_combined_beliefs` keys of each of `claim_ids` the caller reads,
/// before the act deletes them (migration 215), so that [`refold_moved`]
/// writes the same keys afresh for the new audience. The membership of the
/// communities among them is locked ([`scoped_belief::lock_community_scopes`]).
/// Call it with the claims locked and before the act's definer.
async fn scoped_keys(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<ScopeKey>>, VisibilityActError> {
    let mut keys: HashMap<Uuid, Vec<ScopeKey>> = HashMap::new();
    for &claim_id in claim_ids {
        if keys.contains_key(&claim_id) {
            continue;
        }
        let mut rows: Vec<ScopeKey> =
            ScopedBeliefRepository::list_for_claim(&mut *conn, viewer, claim_id)
                .await?
                .into_iter()
                .map(|r| (r.frame_id, r.scope_type, r.scope_id))
                .collect();
        rows.sort();
        rows.dedup();
        keys.insert(claim_id, rows);
    }
    scoped_belief::lock_community_scopes(&mut *conn, keys.values().flatten()).await?;
    Ok(keys)
}

/// Lock the claims the act may write, and their edges, before its definer
/// updates any ([`retraction_cascade::lock_downstream`]); for a `share`, in one
/// statement with the claims its definer locks. An act over
/// [`MAX_ACT_CLAIMS`] is refused by the definer, so nothing is locked for it.
async fn reach_of(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    share: Option<ShareToLock<'_>>,
) -> Result<Downstream, VisibilityActError> {
    if claim_ids.len() > MAX_ACT_CLAIMS {
        return Ok(Downstream::default());
    }
    Ok(retraction_cascade::lock_downstream(&mut *conn, viewer, claim_ids, share).await?)
}

/// What [`before_plan_revert`] read and locked, for [`after_plan_revert`].
#[derive(Debug)]
pub struct PlanRevertReach {
    scoped: HashMap<Uuid, Vec<ScopeKey>>,
    reach: Downstream,
}

/// The first half of a plan revert's widening act (module doc, "The revert of a
/// privatization plan"): lock the batch's claims, those downstream of them and
/// their edges, and read the claims' scoped keys. Call it before the revert
/// locks or writes any claim, on the batch's own transaction on the maintenance
/// connection. At most [`MAX_ACT_CLAIMS`] claims.
///
/// # Errors
/// [`VisibilityActError::Db`] on a failed read or lock; drop the transaction.
pub async fn before_plan_revert(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
) -> Result<PlanRevertReach, VisibilityActError> {
    let reach = reach_of(&mut *conn, viewer, claim_ids, None).await?;
    let scoped = scoped_keys(&mut *conn, viewer, claim_ids).await?;
    Ok(PlanRevertReach { scoped, reach })
}

/// The second half: refold or judge what the reverted claims `moved` carry for
/// their readers now, as [`publicize_claims`] does, remove the folds stored for
/// the readers of before, and record the batch for the replay. A claim whose
/// cached belief nobody changed while the plan held it keeps it, and a claim an
/// earlier batch gave back shows what this one refolds. Call it once the
/// claims have their tenancy back, their edges are re-met and their
/// `item.revert` records are written, all in the same transaction.
///
/// # Errors
/// As [`publicize_claims`]; the batch must not commit.
pub async fn after_plan_revert(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    plan_id: Uuid,
    moved: &[Uuid],
    before: &PlanRevertReach,
) -> Result<(), VisibilityActError> {
    if moved.is_empty() {
        return Ok(());
    }
    // The definer of the other acts deletes these (migration 215).
    for &claim_id in moved {
        ScopedBeliefRepository::delete_folds_of_claim(&mut *conn, claim_id).await?;
        DivergenceRepository::delete_for_claim(&mut *conn, claim_id).await?;
    }
    let unchanged: HashSet<Uuid> = admin_cascade::unchanged_while_held(&mut *conn, plan_id, moved)
        .await?
        .into_iter()
        .collect();
    let downstream: Vec<Uuid> = before.reach.beyond(moved);
    let shown =
        admin_cascade::reverted_and_showing_their_cache(&mut *conn, plan_id, &downstream).await?;
    let refolded = refold_for_new_audience(
        &mut *conn,
        viewer,
        "plan revert",
        moved,
        &unchanged,
        &before.scoped,
        &before.reach,
    )
    .await?;
    for claim_id in shown.into_iter().filter(|c| refolded.contains(c)) {
        ClaimRepository::mirror_refolded_cache_into_truth_conn(&mut *conn, viewer, claim_id)
            .await?;
    }
    admin_cascade::record_plan_revert(&mut *conn, plan_id).await?;
    Ok(())
}

/// Who reads the claims an operator command's batch moved, for
/// [`after_operator_move`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MovedReaders {
    /// A subset of those who read them before (`restrict-claims`).
    Fewer,
    /// Some who did not read them before (`regroup-claims`).
    New,
    /// Those a command took them from, given back by its reversal. The command
    /// ran after this moment.
    Restored(chrono::DateTime<chrono::Utc>),
}

/// One batch of an operator command: what [`lock_operator_move`] and
/// [`before_operator_move`] read, for [`after_operator_move`].
#[derive(Debug)]
pub struct OperatorMove {
    readers: MovedReaders,
    /// The stored folds of the batch's claims, where they gain readers.
    scoped: HashMap<Uuid, Vec<ScopeKey>>,
    /// Of the batch's claims, all BBAs they hold; of the claims their edges give
    /// a BBA, those BBAs.
    held: std::collections::BTreeMap<Uuid, Vec<Uuid>>,
    /// Those of `held` their claim may count.
    counted: HashSet<Uuid>,
    /// The compounds among the claims, with whether the cache was a fold.
    compounds: HashMap<Uuid, bool>,
    /// The batch's claims whose `truth_value` showed the cache.
    shown: HashSet<Uuid>,
}

/// What [`after_operator_move`] left to do once the batch has committed.
#[derive(Debug, Clone, Copy, Default)]
pub struct OperatorMoved {
    /// The claims whose belief is to be refolded, those further downstream left
    /// out.
    pub to_refold: usize,
    /// The record to hand [`crate::admin_cascade::follow_operator_move`]. None:
    /// nothing is left to do.
    pub event: Option<Uuid>,
}

/// The first part of an operator command's batch (module doc, "The operator
/// commands"): for claims that gain readers, lock the membership of the
/// communities they have a stored fold for. Call it with the batch's claims
/// locked and before the batch locks a table, in its transaction on the
/// maintenance connection. It locks no other claim.
///
/// # Errors
/// [`VisibilityActError`] on a failed read or lock; the batch must not commit.
pub async fn lock_operator_move(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    readers: MovedReaders,
) -> Result<OperatorMove, VisibilityActError> {
    let scoped = if readers == MovedReaders::Fewer {
        HashMap::new()
    } else {
        scoped_keys(&mut *conn, viewer, claim_ids).await?
    };
    Ok(OperatorMove {
        readers,
        scoped,
        held: std::collections::BTreeMap::new(),
        counted: HashSet::new(),
        compounds: HashMap::new(),
        shown: HashSet::new(),
    })
}

/// The second part: read what the batch's claims `claim_ids`, and those their
/// edges feed, may count. Call it once the batch holds its table locks, so that no
/// edge can join unseen, and before it writes. It locks nothing.
///
/// # Errors
/// As [`lock_operator_move`].
pub async fn before_operator_move(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    batch: &mut OperatorMove,
) -> Result<(), VisibilityActError> {
    for &id in claim_ids {
        let all =
            DerivationScopeRepository::combine_input_ids_for_claim(&mut *conn, viewer, id).await?;
        batch.held.insert(id, all);
    }
    for given in EdgeRepository::live_edge_bbas_sourced_by(&mut *conn, viewer, claim_ids).await? {
        if !claim_ids.contains(&given.holder_id) {
            let held = batch.held.entry(given.holder_id).or_default();
            held.push(given.mass_function_id);
        }
    }
    batch.counted = may_count(&mut *conn, &batch.held).await?;
    let concerned: Vec<Uuid> = batch.held.keys().copied().collect();
    for id in claim_role::compounds_among_by_definer(&mut *conn, &concerned).await? {
        let fold = crate::edge_factor::cache_is_a_fold(&mut *conn, viewer, id)
            .await
            .map_err(refold_error)?;
        batch.compounds.insert(id, fold);
    }
    batch.shown = admin_cascade::showing_their_cache(&mut *conn, claim_ids, &[])
        .await?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    Ok(())
}

/// The last part: of the batch's claims `moved`, refold those whose new readers
/// may not be served what they show, and record every claim whose belief is to
/// be refolded once the batch has committed. `command` names it there. Call it
/// once the claims, their rows and their edges have the tenancy the batch gives
/// them, in the same transaction.
///
/// # Errors
/// As [`publicize_claims`]; the batch must not commit.
pub async fn after_operator_move(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    command: &str,
    moved: &[Uuid],
    before: &OperatorMove,
) -> Result<OperatorMoved, VisibilityActError> {
    let readers = before.readers;
    let has_new_readers = |c: &Uuid| readers != MovedReaders::Fewer && moved.contains(c);
    let unchanged: HashSet<Uuid> = match readers {
        MovedReaders::Restored(since) => {
            let held = admin_cascade::HeldSince::Moment(since);
            admin_cascade::unchanged_while_held(&mut *conn, held, moved)
                .await?
                .into_iter()
                .collect()
        }
        MovedReaders::Fewer | MovedReaders::New => HashSet::new(),
    };

    // A source that an earlier batch or act moved, and whose follow-up is still to
    // come, left these claims a BBA of the number it showed its earlier readers.
    // The refold below derives it anew, so whoever holds one is refolded.
    let gaining: Vec<Uuid> = moved.iter().copied().filter(has_new_readers).collect();
    let feeders = admin_cascade::unfollowed_feeders_if_defined(&mut *conn, &gaining, &[]).await?;
    let stale_input: HashSet<Uuid> = feeders.iter().map(|(_, holder)| *holder).collect();

    let may = may_count(&mut *conn, &before.held).await?;
    let mut refold: Vec<Uuid> = Vec::new();
    let mut rescope: Vec<Uuid> = Vec::new();
    let mut stored_anew: HashSet<Uuid> = HashSet::new();
    for (claim_id, held) in &before.held {
        let loses = (held.iter()).any(|b| before.counted.contains(b) && !may.contains(b));
        let gains = (held.iter()).any(|b| may.contains(b) && !before.counted.contains(b));
        let judged = has_new_readers(claim_id) && !unchanged.contains(claim_id);
        let (other, compound) = match before.compounds.get(claim_id) {
            Some(was_fold) => (*was_fold && loses, true),
            None => (loses || gains || stale_input.contains(claim_id), false),
        };
        let stale = if other && !compound {
            true
        } else if other || judged {
            crate::edge_factor::cache_may_not_be_served(&mut *conn, viewer, *claim_id)
                .await
                .map_err(refold_error)?
        } else {
            false
        };
        if stale {
            refold.push(*claim_id);
        }
        // The Beta track counts what the claim's readers could read, admitted to
        // the cache or not.
        let all_may = held.iter().all(|b| may.contains(b));
        if stale || loses || gains || (has_new_readers(claim_id) && !all_may) {
            stored_anew.insert(*claim_id);
            if !stale && !has_new_readers(claim_id) {
                rescope.push(*claim_id);
            }
        }
    }

    // Claims with new readers may not show them the earlier number for a moment,
    // so theirs are refolded here, also where one of them feeds another. Every
    // other claim shows a number its readers were served already.
    let now: Vec<Uuid> = (refold.iter().copied()).filter(has_new_readers).collect();
    let mut refolded_now: HashSet<Uuid> = HashSet::new();
    if !gaining.is_empty() {
        let given = feeders.iter().map(|(source, _)| *source).collect();
        let mut reach = Downstream::of_batch(moved, given);
        let mut next = now;
        loop {
            let done = retraction_cascade::cascade_after_widening(
                &mut *conn,
                viewer,
                &next,
                &reach,
                WideningWalk::Act,
            )
            .await
            .map_err(refold_error)?;
            refolded_now.extend(done.report.recomputed);
            refolded_now.extend(
                (done.refolded.into_iter())
                    .filter(|(_, shows)| *shows)
                    .map(|(id, _)| id),
            );
            // A compound keeps its cache when a BBA it holds is derived anew, so
            // it is judged again by those it holds now.
            next = Vec::new();
            for claim_id in before.compounds.keys() {
                if gaining.contains(claim_id)
                    && !unchanged.contains(claim_id)
                    && !refold.contains(claim_id)
                    && crate::edge_factor::cache_may_not_be_served(&mut *conn, viewer, *claim_id)
                        .await
                        .map_err(refold_error)?
                {
                    next.push(*claim_id);
                }
            }
            if next.is_empty() {
                break;
            }
            refold.extend(&next);
            stored_anew.extend(&next);
            reach = Downstream::of_batch(moved, BTreeSet::new());
        }
    }
    if readers == MovedReaders::New {
        HypothesisRepository::clear_voi_scores_conn(&mut *conn, viewer, moved).await?;
    }
    for claim_id in moved {
        let refolded = refolded_now.contains(claim_id);
        if refolded && before.shown.contains(claim_id) {
            ClaimRepository::mirror_refolded_cache_into_truth_conn(&mut *conn, viewer, *claim_id)
                .await?;
        }
        if stored_anew.contains(claim_id) {
            crate::ds_divergence::rebuild_beta_track(&mut *conn, viewer, *claim_id)
                .await
                .map_err(|e| refold_error(format!("Beta track: {e}")))?;
        }
        if !has_new_readers(claim_id) {
            continue;
        }
        let keys = before.scoped.get(claim_id).map_or(&[][..], Vec::as_slice);
        let rewrite = refolded
            || stored_anew.contains(claim_id)
            || !scoped_belief::scopes_reach_audience(&mut *conn, viewer, *claim_id, keys)
                .await
                .map_err(refold_error)?;
        if rewrite {
            ScopedBeliefRepository::delete_folds_of_claim(&mut *conn, *claim_id).await?;
            DivergenceRepository::delete_for_claim(&mut *conn, *claim_id).await?;
            scoped_belief::refresh_scoped_beliefs(&mut *conn, viewer, *claim_id, keys)
                .await
                .map_err(refold_error)?;
        }
    }
    let event = if refold.is_empty() && rescope.is_empty() {
        None
    } else {
        Some(admin_cascade::record_operator_move(&mut *conn, command, &refold, &rescope).await?)
    };
    Ok(OperatorMoved {
        to_refold: refold.len(),
        event,
    })
}

/// Those of the BBAs `held`, by claim, their claim's cached belief may count now.
async fn may_count(
    conn: &mut sqlx::PgConnection,
    held: &std::collections::BTreeMap<Uuid, Vec<Uuid>>,
) -> Result<HashSet<Uuid>, VisibilityActError> {
    let all: Vec<Uuid> = held.values().flatten().copied().collect();
    Ok(DerivationScopeRepository::cache_admissible(&mut *conn, &all).await?)
}

/// [`refold_for_new_audience`] for every claim the act reported
/// `moved_outcome` for, refusing first if the session cannot write one of them.
async fn refold_moved(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: &str,
    outcomes: &[VisibilityActOutcome],
    moved_outcome: &str,
    scoped: &HashMap<Uuid, Vec<ScopeKey>>,
    reach: &Downstream,
) -> Result<(), VisibilityActError> {
    let moved: Vec<Uuid> = outcomes
        .iter()
        .filter(|o| o.outcome == moved_outcome)
        .map(|o| o.claim_id)
        .collect();
    if moved.is_empty() {
        return Ok(());
    }
    let unwritable = ClaimRepository::claims_not_writable_on_session(&mut *conn, &moved).await?;
    if !unwritable.is_empty() {
        let ids = unwritable
            .iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(DbError::Refused {
            kind: RefusalKind::Authority,
            message: format!(
                "{act}: refused, and nothing was changed: this session does not itself write \
                 the group that would own {ids}, so their cached belief cannot be recomputed \
                 for the new audience. Make the call as a member who writes that group."
            ),
        }
        .into());
    }
    let unchanged = HashSet::new();
    refold_for_new_audience(&mut *conn, viewer, act, &moved, &unchanged, scoped, reach)
        .await
        .map(|_| ())
}

/// Refold the cached belief of the `moved` claims and of the claims downstream
/// of them (`reach`), then write each moved claim's scoped rows afresh at the
/// keys it had before the act (`scoped`). The VOI scores the moved claims carry
/// are removed (see the module doc). The cached belief of a claim in `unchanged`
/// is one its readers were served before; it stays, and so does what the claim
/// gives downstream. Returns the claims downstream refolded.
async fn refold_for_new_audience(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: &str,
    moved: &[Uuid],
    unchanged: &HashSet<Uuid>,
    scoped: &HashMap<Uuid, Vec<ScopeKey>>,
    reach: &Downstream,
) -> Result<Vec<Uuid>, VisibilityActError> {
    let to_refold: Vec<Uuid> = moved
        .iter()
        .filter(|c| !unchanged.contains(c))
        .copied()
        .collect();
    // Another act may have yet to follow a claim that feeds one of these: what
    // that one's edges give is derived anew here too. Such an act can commit
    // while this one folds, so the question is asked again after each walk.
    let fed = reach.with(moved);
    let mut given = BTreeSet::new();
    let mut refolded: HashMap<Uuid, bool> = HashMap::new();
    let mut recomputed: BTreeSet<Uuid> = BTreeSet::new();
    let mut first = true;
    loop {
        let known: Vec<Uuid> = moved.iter().chain(&given).copied().collect();
        let feeders = admin_cascade::unfollowed_feeders(&mut *conn, &fed, &known).await?;
        if feeders.is_empty() && !first {
            break;
        }
        first = false;
        given.extend(feeders.into_iter().map(|(source, _)| source));
        let widened = retraction_cascade::cascade_after_widening(
            &mut *conn,
            viewer,
            &to_refold,
            &reach.with_given(given.clone()),
            WideningWalk::Act,
        )
        .await
        .map_err(refold_error)?;
        tracing::debug!(
            refolded = widened.report.recomputed.len(),
            left = widened.report.errors.len(),
            "{act}: claims downstream refolded"
        );
        refolded.extend(widened.refolded);
        recomputed.extend(widened.report.recomputed);
    }
    HypothesisRepository::clear_voi_scores_conn(&mut *conn, viewer, moved).await?;
    for &claim_id in moved {
        let admissible =
            unchanged.contains(&claim_id) || refolded.get(&claim_id).copied().unwrap_or(false);
        // The Beta track, rebuilt from the evidence the new audience may read
        // (see the module doc, "The Beta track"). For every moved claim, with
        // or without a cache-owner frame: the track is served either way.
        let track = crate::ds_divergence::rebuild_beta_track(&mut *conn, viewer, claim_id)
            .await
            .map_err(|e| refold_error(format!("Beta track: {e}")))?;
        tracing::debug!(%claim_id, ?track, "{act}: Beta track rebuilt");
        // `truth_value` may be a copy of the cache as folded for the OLD
        // audience (see the module doc, "truth_value"): replace it with the
        // cached value, which is a fold of what the new audience may read.
        if admissible {
            ClaimRepository::mirror_refolded_cache_into_truth_conn(&mut *conn, viewer, claim_id)
                .await?;
        }
        // The scoped rows the definer deleted as stale, folded for the new
        // audience (see the module doc, "Scoped beliefs").
        if let Some(keys) = scoped.get(&claim_id).filter(|k| !k.is_empty()) {
            let report = scoped_belief::refresh_scoped_beliefs(&mut *conn, viewer, claim_id, keys)
                .await
                .map_err(refold_error)?;
            tracing::debug!(%claim_id, ?report, "{act}: scoped beliefs recomputed");
        }
    }
    Ok(recomputed.into_iter().collect())
}

/// One moved claim's Beta track as [`rebuild_moved_beta_tracks`] found and
/// rebuilt it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct MovedTrack {
    /// The claim.
    pub claim_id: Uuid,
    /// `(beta_alpha, beta_beta)` before, a `NULL` read as the prior.
    pub before: (f64, f64),
    /// `(beta_alpha, beta_beta)` rebuilt.
    pub after: (f64, f64),
    /// BBAs the rebuild counted (admissible for the claim's audience).
    pub counted: usize,
    /// Counted-method BBAs the rebuild left out (inadmissible or unparsable).
    pub left_out: usize,
    /// `ds_bayesian_divergence` rows of the claim deleted.
    pub divergence_rows_cleared: u64,
}

/// What [`rebuild_moved_beta_tracks`] did.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct MovedTracksReport {
    /// Whether the rebuilt tracks were committed (`false`: a dry run, every
    /// claim's transaction rolled back).
    pub applied: bool,
    /// Distinct claims the act audit rows name.
    pub moved_claims: usize,
    /// Every claim rebuilt (or, in a dry run, that would be).
    pub rebuilt: Vec<MovedTrack>,
    /// Claims an audit row names that no longer exist.
    pub missing: Vec<Uuid>,
    /// Claims whose rebuild failed, with the error; each rolled back alone.
    pub failed: Vec<(Uuid, String)>,
}

/// The one-off rebuild of the Beta track of every claim a widening act moved
/// BEFORE the act rebuilt it (backlog 6e4ff46e, "The Beta track" in the
/// module doc): claims an act moved before this code was deployed still carry
/// the track their old audience's evidence built, and serve it to the new
/// audience.
///
/// The claims are the ones named by the act audit rows
/// (`security_events`, `claim.publicized` and `claim.shared_with_team`,
/// `details.claim_ids`), restricted to acts recorded before `moved_before`
/// when it is given (the deploy time: a claim moved after it was rebuilt by
/// its act). For each, in its own transaction:
///
/// * the claim row is locked `FOR UPDATE`, which also blocks a live evidence
///   write's foreign-key check, so no increment lands between the rebuild's
///   read and its write;
/// * its track is rebuilt by [`crate::ds_divergence::rebuild_beta_track`],
///   the act's own rebuild, for the claim's CURRENT tenancy;
/// * every `ds_bayesian_divergence` row of the claim is deleted, as the
///   widening definers delete them when they move a claim (migration 242):
///   each row a live write recorded since the move compared against the
///   leaky track, and it is served to the new audience.
///
/// Without `apply` every transaction is rolled back, so the report states
/// what an applying run would write and nothing changes. A claim that no
/// longer exists is reported and skipped; a claim whose rebuild fails is
/// reported, rolled back alone, and the run goes on.
///
/// Must run on a maintenance connection with a bypass viewer: the audit rows,
/// the claims and their evidence span every owner.
///
/// # Errors
/// A refused (non-bypass) viewer, or a database error outside one claim's
/// rebuild (the audit read, a transaction that cannot begin or end).
pub async fn rebuild_moved_beta_tracks(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    moved_before: Option<chrono::DateTime<chrono::Utc>>,
    apply: bool,
) -> Result<MovedTracksReport, DbError> {
    use sqlx::Connection;
    if !viewer.is_bypass() {
        return Err(DbError::Refused {
            kind: RefusalKind::Authority,
            message: "rebuild_moved_beta_tracks runs across every owner: it needs a \
                      maintenance connection and a bypass viewer"
                .to_string(),
        });
    }
    let claim_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT c.id::uuid \
           FROM security_events e \
          CROSS JOIN LATERAL jsonb_array_elements_text( \
                CASE WHEN jsonb_typeof(e.details -> 'claim_ids') = 'array' \
                     THEN e.details -> 'claim_ids' ELSE '[]'::jsonb END) AS c(id) \
          WHERE e.event_type IN ('claim.publicized', 'claim.shared_with_team') \
            AND e.success \
            AND ($1::timestamptz IS NULL OR e.created_at < $1::timestamptz) \
          ORDER BY 1",
    )
    .bind(moved_before)
    .fetch_all(&mut *conn)
    .await?;

    let mut report = MovedTracksReport {
        applied: apply,
        moved_claims: claim_ids.len(),
        ..MovedTracksReport::default()
    };
    for claim_id in claim_ids {
        let mut tx = conn.begin().await?;
        let before: Option<(f64, f64)> = sqlx::query_as(
            "SELECT COALESCE(beta_alpha, 1.0)::float8, COALESCE(beta_beta, 1.0)::float8 \
               FROM claims WHERE id = $1 FOR UPDATE",
        )
        .bind(claim_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(before) = before else {
            tx.rollback().await?;
            report.missing.push(claim_id);
            continue;
        };
        let rebuilt =
            match crate::ds_divergence::rebuild_beta_track(&mut tx, viewer, claim_id).await {
                Ok(track) => track,
                Err(e) => {
                    tx.rollback().await?;
                    tracing::warn!(%claim_id, "moved-claim Beta-track rebuild failed: {e}");
                    report.failed.push((claim_id, e));
                    continue;
                }
            };
        let cleared = sqlx::query("DELETE FROM ds_bayesian_divergence WHERE claim_id = $1")
            .bind(claim_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if apply {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        report.rebuilt.push(MovedTrack {
            claim_id,
            before,
            after: rebuilt.params,
            counted: rebuilt.counted,
            left_out: rebuilt.left_out,
            divergence_rows_cleared: cleared,
        });
    }
    Ok(report)
}

// ── Selections and dry runs (backlog 02d9e9a1; module doc) ──────────────────

/// The most claims one act moves: the definers' own cap (migration 206).
pub const MAX_ACT_CLAIMS: usize = 500;

/// The most claims a selection walk reaches (moved and boundaries) before it
/// stops as capped. Bounds the walk's reads and previews.
pub const MAX_WALK_CLAIMS: usize = 2_000;

/// The deepest a selection walks.
pub const MAX_SELECTION_DEPTH: u32 = 10;

/// A selection's depth when it names none.
pub const DEFAULT_SELECTION_DEPTH: u32 = 3;

/// The edge types a selection follows when it names none.
pub const DEFAULT_SELECTION_EDGE_TYPES: &[&str] = &["decomposes_to", "supports"];

/// The claim-to-claim relationships a selection may follow: the structural
/// and epistemic links that put claims into one body of work. `supersedes`
/// (a version chain), the contradiction edges and the paper and workflow
/// links are not among them.
pub const SELECTION_EDGE_TYPES: &[&str] = &[
    "decomposes_to",
    "supports",
    "corroborates",
    "elaborates",
    "specializes",
    "generalizes",
    "refines",
    "section_follows",
    "continues_argument",
];

/// Which way a selection follows an edge from a claim it has reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SelectionDirection {
    /// From the edge's source to its target (`R decomposes_to C`: R to C).
    Outgoing,
    /// From the edge's target to its source (`E supports R`: R to E).
    Incoming,
    /// Both.
    Both,
}

impl SelectionDirection {
    /// `outgoing`, `incoming` or `both`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "outgoing" => Some(Self::Outgoing),
            "incoming" => Some(Self::Incoming),
            "both" => Some(Self::Both),
            _ => None,
        }
    }

    const fn outgoing(self) -> bool {
        matches!(self, Self::Outgoing | Self::Both)
    }

    const fn incoming(self) -> bool {
        matches!(self, Self::Incoming | Self::Both)
    }
}

/// A root claim and the closure to walk from it (module doc, "Selections").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Selection {
    /// The claim the walk starts from; part of the plan if the act may move it.
    pub root: Uuid,
    /// Relationships followed, canonical spelling, each in
    /// [`SELECTION_EDGE_TYPES`].
    pub edge_types: Vec<String>,
    /// Which way edges are followed.
    pub direction: SelectionDirection,
    /// Edges followed from the root at most (0: the root alone).
    pub max_depth: u32,
}

impl Selection {
    /// A selection from a request's raw fields, with the defaults for those
    /// it omits.
    ///
    /// # Errors
    /// A message naming the bad field: an edge type outside
    /// [`SELECTION_EDGE_TYPES`], an empty `edge_types`, a direction other
    /// than `outgoing` / `incoming` / `both`, or a depth over
    /// [`MAX_SELECTION_DEPTH`].
    pub fn new(
        root: Uuid,
        edge_types: Option<&[String]>,
        direction: Option<&str>,
        max_depth: Option<u32>,
    ) -> Result<Self, String> {
        let edge_types: Vec<String> = match edge_types {
            None => DEFAULT_SELECTION_EDGE_TYPES
                .iter()
                .map(|t| (*t).to_string())
                .collect(),
            Some(raw) => {
                let mut out: Vec<String> = Vec::with_capacity(raw.len());
                for t in raw {
                    let canonical =
                        epigraph_core::edge::relationships::canonical_relationship(t.trim());
                    if !SELECTION_EDGE_TYPES.contains(&canonical) {
                        return Err(format!(
                            "selection.edge_types: {t:?} is not followed by a selection; \
                             use any of {}",
                            SELECTION_EDGE_TYPES.join(", ")
                        ));
                    }
                    if !out.iter().any(|o| o == canonical) {
                        out.push(canonical.to_string());
                    }
                }
                if out.is_empty() {
                    return Err(
                        "selection.edge_types: name at least one edge type, or omit \
                                it for decomposes_to and supports"
                            .to_string(),
                    );
                }
                out
            }
        };
        let direction = match direction.map(str::trim).filter(|d| !d.is_empty()) {
            None => SelectionDirection::Outgoing,
            Some(d) => SelectionDirection::parse(d).ok_or_else(|| {
                format!("selection.direction: {d:?} is not outgoing, incoming or both")
            })?,
        };
        let max_depth = max_depth.unwrap_or(DEFAULT_SELECTION_DEPTH);
        if max_depth > MAX_SELECTION_DEPTH {
            return Err(format!(
                "selection.max_depth: {max_depth} is deeper than {MAX_SELECTION_DEPTH}"
            ));
        }
        Ok(Self {
            root,
            edge_types,
            direction,
            max_depth,
        })
    }
}

/// Which widening act a plan is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WideningAct {
    /// `publicize_claims`: group to public.
    Publicize,
    /// `share_claims_with_team` into `group_id`.
    ShareWithTeam {
        /// The team.
        group_id: Uuid,
        /// Take the claims' saved revisions along (migration 456).
        hull: bool,
    },
}

impl WideningAct {
    const fn name(self) -> &'static str {
        match self {
            Self::Publicize => "publicize_claims",
            Self::ShareWithTeam { .. } => "share_claims_with_team",
        }
    }

    /// The definer's own classification of `ids`, without acting.
    async fn preview(
        self,
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<Vec<VisibilityActOutcome>, DbError> {
        match self {
            Self::Publicize => ClaimRepository::preview_publicize_conn(conn, ids).await,
            Self::ShareWithTeam { group_id, hull } => {
                ClaimRepository::preview_share_with_team_conn(conn, ids, group_id, hull).await
            }
        }
    }

    /// Whether the act takes saved revisions along with the claims it names.
    const fn takes_revisions(self) -> bool {
        matches!(self, Self::ShareWithTeam { hull: true, .. })
    }

    /// `narrow_claims`' `to` for this act's inverse.
    const fn inverse(self) -> NarrowTo {
        match self {
            Self::Publicize => NarrowTo::Group,
            Self::ShareWithTeam { .. } => NarrowTo::Private,
        }
    }

    /// The definer's classification of `ids` for a selection, which acts on
    /// the claims it may move and stops at the others. A claim whose saved
    /// revision may not move cannot move either (the act is all or nothing),
    /// so it is answered with the revision's refusal and
    /// [`VisibilityActOutcome::revision_of`] naming THAT revision. One row
    /// per id of `ids` the definer answered.
    async fn classify_for_walk(
        self,
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, VisibilityActOutcome>, DbError> {
        let mut out: HashMap<Uuid, VisibilityActOutcome> = HashMap::new();
        let mut asked: Vec<Uuid> = ids.to_vec();
        // Each round drops at least one id, so it ends. It asks again because
        // a revision answers under ONE claim, and may hold back another too.
        while !asked.is_empty() {
            let rows = self.preview(&mut *conn, &asked).await?;
            let parent: HashMap<Uuid, Uuid> = rows
                .iter()
                .filter_map(|o| o.revision_of.map(|p| (o.claim_id, p)))
                .collect();
            let mut dropped: HashMap<Uuid, VisibilityActOutcome> = HashMap::new();
            for o in rows.iter().filter(|o| !accepted(&o.outcome)) {
                let mut named = o.claim_id;
                while let Some(p) = parent.get(&named) {
                    named = *p;
                }
                let of = (named != o.claim_id).then_some(o.claim_id);
                let entry = dropped
                    .entry(named)
                    .or_insert_with(|| VisibilityActOutcome {
                        claim_id: named,
                        outcome: o.outcome.clone(),
                        revision_of: of,
                    });
                // Its own refusal says more than its revision's.
                if of.is_none() && entry.revision_of.is_some() {
                    entry.outcome.clone_from(&o.outcome);
                    entry.revision_of = None;
                }
            }
            if dropped.is_empty() || !self.takes_revisions() {
                for o in rows.into_iter().filter(|o| o.revision_of.is_none()) {
                    out.insert(o.claim_id, o);
                }
                break;
            }
            asked.retain(|id| !dropped.contains_key(id));
            out.extend(dropped);
        }
        Ok(out)
    }
}

/// Whether the definer would act on (or, `already_public`, accept) a claim
/// it classified so.
fn accepted(outcome: &str) -> bool {
    matches!(outcome, "publicize" | "already_public" | "share")
}

/// What an act takes: the explicit ids of #784, or a selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActTarget {
    /// 1 to [`MAX_ACT_CLAIMS`] claim ids.
    Ids(Vec<Uuid>),
    /// A root and the closure to walk from it.
    Selection(Selection),
    /// A hierarchical workflow, by the id of any generation: its whole lineage
    /// (module doc, "Workflows"). Share only.
    Workflow(Uuid),
}

/// The workflow a plan was made from.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlannedWorkflow {
    /// The id the call named.
    pub workflow_id: Uuid,
    /// The plan's level-3 operation atoms that stay private to another group
    /// than the target, so its readers will not see them, and the versions of
    /// them that do: another workflow or a document uses them too, or the
    /// caller may not share them. The first kind can be shared by `claim_ids`.
    /// A use the caller cannot read does not count and is not reported.
    pub operation_atoms_left: Vec<Uuid>,
    /// Those of them the act would otherwise take as saved revisions of an atom
    /// that goes ([`NamedWorkflow::versions_left`]).
    #[serde(skip)]
    versions_left: Vec<Uuid>,
}

impl PlannedWorkflow {
    fn named(&self) -> NamedWorkflow<'_> {
        NamedWorkflow {
            id: self.workflow_id,
            versions_left: &self.versions_left,
        }
    }

    /// Of `outcomes`, what the act takes with `atoms` (operation atoms only
    /// this workflow uses): a saved revision of one that something else uses
    /// stays, by the test the atoms themselves passed, and is listed.
    async fn leave_used_versions(
        &mut self,
        conn: &mut sqlx::PgConnection,
        viewer: &epigraph_db::visibility::Viewer,
        atoms: &[Uuid],
        outcomes: &mut Vec<VisibilityActOutcome>,
    ) -> Result<(), VisibilityActError> {
        let versions = revisions_of(atoms, outcomes);
        self.versions_left =
            WorkflowRepository::atoms_used_elsewhere(conn, viewer, self.workflow_id, &versions)
                .await?;
        outcomes.retain(|o| !self.versions_left.contains(&o.claim_id));
        self.operation_atoms_left.extend(&self.versions_left);
        self.operation_atoms_left.sort_unstable();
        self.operation_atoms_left.dedup();
        Ok(())
    }
}

/// The saved revisions in `outcomes` that belong to one of `atoms`, over any
/// number of steps: the definer names for each the claim it was reached from,
/// which may be a revision itself.
fn revisions_of(atoms: &[Uuid], outcomes: &[VisibilityActOutcome]) -> Vec<Uuid> {
    let mut found: HashSet<Uuid> = atoms.iter().copied().collect();
    let mut out = Vec::new();
    loop {
        let more: Vec<Uuid> = outcomes
            .iter()
            .filter(|o| o.revision_of.is_some_and(|of| found.contains(&of)))
            .map(|o| o.claim_id)
            .filter(|id| !found.contains(id))
            .collect();
        if more.is_empty() {
            return out;
        }
        found.extend(&more);
        out.extend(more);
    }
}

/// A claim the act would take, and how the walk reached it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlannedClaim {
    /// The claim.
    pub claim_id: Uuid,
    /// Edges from the root (0 for the root and for an explicit id).
    pub depth: u32,
    /// The definer's classification: `publicize`, `already_public` or `share`.
    pub outcome: String,
    /// Set for a saved revision the act takes along: the claim it is a
    /// revision of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_of: Option<Uuid>,
    /// The claim the walk came from, absent at depth 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reached_from: Option<Uuid>,
    /// The relationship of the edge it came over, absent at depth 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
}

/// A claim the act would NOT take, and why: the walk stopped there. Never
/// moved by the act.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlanBoundary {
    /// The claim.
    pub claim_id: Uuid,
    /// Edges from the root.
    pub depth: u32,
    /// The definer's refusal (`refused_not_writer`, `refused_not_private`,
    /// `refused_sealed`, `refused_not_admin`, `refused_not_team_writer`,
    /// `refused_not_human`; `refused_not_author` on a database below
    /// migration 430), `not_found` (no longer readable), or
    /// `not_current` (a superseded claim, not walked into).
    pub reason: String,
    /// The reason in words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    /// The reason is this saved revision's, not the claim's own: the claim
    /// does not move without it (`hull: false` shares it alone).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub because_of_revision: Option<Uuid>,
    /// The claim the walk came from, absent at depth 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reached_from: Option<Uuid>,
    /// The relationship of the edge it came over, absent at depth 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
}

/// What an act would do: the claims it would take and the boundaries where it
/// stops. Built by [`plan`] from the definer's own classification.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VisibilityPlan {
    /// The selection walked, absent for an explicit id list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection: Option<Selection>,
    /// The workflow the claims are the plan of, when the call named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<PlannedWorkflow>,
    /// Claims the act would take, in the order reached.
    pub claims: Vec<PlannedClaim>,
    /// Claims where the walk stopped, in the order reached.
    pub boundaries: Vec<PlanBoundary>,
    /// The walk reached more than [`MAX_ACT_CLAIMS`] claims to take or more
    /// than [`MAX_WALK_CLAIMS`] in all, and stopped: the plan is incomplete
    /// and the act refuses it.
    pub capped: bool,
    /// On a dry run the act would carry out (claims to take, not capped, and
    /// for an id list no refused id): what it would do to the edges and
    /// evidence of the planned claims the caller can read, measured by
    /// running the act and rolling it back ([`PlanEffects`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effects: Option<PlanEffects>,
}

/// One stored tenancy: `visibility`, `owner_group_id`, `co_owner_group_id`.
///
/// A group the caller is not in is never named: its id is `None` and the
/// matching `*_withheld` flag is set ([`Self::withhold_foreign`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StoredTenancy {
    /// `group` or `public`.
    pub visibility: Option<String>,
    /// The owner group, when it is one of the caller's.
    pub owner_group_id: Option<Uuid>,
    /// An edge's co-owner group (the other endpoint's), when it has one and
    /// it is one of the caller's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub co_owner_group_id: Option<Uuid>,
    /// The owner group is set but is not one of the caller's, so it is not
    /// named.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub owner_group_withheld: bool,
    /// The co-owner group is set but is not one of the caller's, so it is
    /// not named.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub co_owner_group_withheld: bool,
}

impl StoredTenancy {
    const fn stored(
        visibility: Option<String>,
        owner_group_id: Option<Uuid>,
        co_owner_group_id: Option<Uuid>,
    ) -> Self {
        Self {
            visibility,
            owner_group_id,
            co_owner_group_id,
            owner_group_withheld: false,
            co_owner_group_withheld: false,
        }
    }

    /// Withhold every group id not in `own` (the caller's groups).
    fn withhold_foreign(mut self, own: &HashSet<Uuid>) -> Self {
        if self.owner_group_id.is_some_and(|g| !own.contains(&g)) {
            self.owner_group_id = None;
            self.owner_group_withheld = true;
        }
        if self.co_owner_group_id.is_some_and(|g| !own.contains(&g)) {
            self.co_owner_group_id = None;
            self.co_owner_group_withheld = true;
        }
        self
    }
}

/// The groups a dry run's report may name for `viewer`: the groups it reads
/// as a member and the groups it writes (an elevated viewer binds no read
/// set, so only its writable groups), and the nil owner of a public row no
/// writer owns (it names no group).
fn own_groups(viewer: &epigraph_db::visibility::Viewer) -> HashSet<Uuid> {
    viewer
        .group_bind()
        .unwrap_or_default()
        .iter()
        .chain(viewer.writable_groups())
        .copied()
        .chain([Uuid::nil()])
        .collect()
}

/// A selection's boundary reason for a superseded claim (root or reached).
const NOT_CURRENT: &str = "not_current";
const NOT_CURRENT_DETAIL: &str =
    "the claim is superseded; a selection does not move it or walk from it";

/// Whether the act would MOVE a claim it classified so (not merely accept
/// it, as `already_public`).
fn moves(outcome: &str) -> bool {
    matches!(outcome, "publicize" | "share")
}

/// An edge of a planned claim, or of a workflow a publicize publishes, before
/// and after the act.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlannedEdge {
    /// The edge.
    pub edge_id: Uuid,
    /// Its source.
    pub source_id: Uuid,
    /// Its source's type.
    pub source_type: String,
    /// Its target.
    pub target_id: Uuid,
    /// Its target's type.
    pub target_type: String,
    /// Its relationship.
    pub relationship: String,
    /// Its tenancy now.
    pub before: StoredTenancy,
    /// Its tenancy after the act; `None` when the caller can no longer read
    /// the edge after it (then it is reported kept: nothing the caller reads
    /// says it widened).
    pub after: Option<StoredTenancy>,
}

/// An evidence row of a planned claim, as the act would leave it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlannedEvidence {
    /// The evidence row.
    pub evidence_id: Uuid,
    /// Its claim.
    pub claim_id: Uuid,
    /// Its tenancy, now and after the act.
    pub tenancy: StoredTenancy,
}

/// What a dry run's trial of the act did to the edges and evidence of the
/// planned claims it MOVES (not an `already_public` one): the edges whose two
/// ends the caller reads, and the evidence the caller reads, naming no group
/// the caller is not in (backlog
/// 02d9e9a1, the
/// plan's "edges that widen or stay narrowed, evidence that stays pinned").
/// The act's own cascade decided it (migration 206's re-meet, 110's pins,
/// 284's declared edges); the trial is rolled back. When a publicize
/// publishes workflows, the edges are those of the workflows too.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct PlanEffects {
    /// Incident edges the act widens: public after and not before, or no
    /// longer requiring a group they required (an edge is read by the
    /// members of its owner group AND of its co-owner group). Re-met to the
    /// moved claims' new audience.
    pub edges_widened: Vec<PlannedEdge>,
    /// Incident edges the act leaves as narrow as they were, or narrower:
    /// unchanged, or still requiring every group they required (an edge to a
    /// claim that stays behind keeps that claim's group; a declared edge
    /// keeps its declaration).
    pub edges_kept: Vec<PlannedEdge>,
    /// Evidence rows that move with their claim.
    pub evidence_moved: usize,
    /// Evidence rows that stay where they are (pinned private, migration
    /// 110).
    pub evidence_kept: Vec<PlannedEvidence>,
    /// A publicize only: the experiments that become public with their
    /// hypothesis, and their results with them, among those the caller reads.
    /// The ones with a protocol come first: it is text of its own, which may
    /// restate claims that stay private.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub experiments_published: Vec<PublishedExperiment>,
    /// More than [`MAX_EFFECT_ROWS`] incident edges, evidence rows or
    /// experiments: the lists cover the first of them only.
    pub truncated: bool,
    /// Saved revisions of the planned claims, among those the caller reads,
    /// that would stay in their group, so the new audience could not open
    /// them.
    pub revisions_left_behind: Vec<Uuid>,
    /// The workflows the act names or touches ([`ActReport::workflows`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<WorkflowRowOutcome>,
    /// [`ActReport::unreadable_parts_left_out`], had the act run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable_parts_left_out: Option<bool>,
    /// How the act could be taken back: every claim it would move, whoever
    /// wrote it.
    pub undo: Undo,
}

/// The most incident edges, and evidence rows, a dry run's trial reports.
pub const MAX_EFFECT_ROWS: usize = 5_000;

impl VisibilityPlan {
    /// The ids of [`Self::claims`].
    #[must_use]
    pub fn claim_ids(&self) -> Vec<Uuid> {
        self.claims.iter().map(|c| c.claim_id).collect()
    }

    /// The claims to hand the act: [`Self::claims`] less the saved revisions,
    /// which the act finds again itself.
    fn named_ids(&self) -> Vec<Uuid> {
        self.claims
            .iter()
            .filter(|c| c.revision_of.is_none())
            .map(|c| c.claim_id)
            .collect()
    }

    fn movers(&self) -> Vec<Uuid> {
        self.claims
            .iter()
            .filter(|c| moves(&c.outcome))
            .map(|c| c.claim_id)
            .collect()
    }
}

/// An act's answer: the definer's outcomes when it ran, the plan when one was
/// made (a selection, or a dry run).
#[derive(Debug, Clone)]
pub struct ActReport {
    /// The plan, for a selection or a dry run; `None` for an explicit id list
    /// that was acted on (the #784 shape).
    pub plan: Option<VisibilityPlan>,
    /// The act's per-claim outcomes; empty on a dry run.
    pub results: Vec<VisibilityActOutcome>,
    /// How to take the act back; `None` on a dry run (whose plan carries it,
    /// [`PlanEffects::undo`]) and when nothing moved.
    pub undo: Option<Undo>,
    /// Saved revisions the caller reads that the new audience does not: they
    /// stayed in their group ([`PlanEffects::revisions_left_behind`] on a dry
    /// run).
    pub revisions_left_behind: Vec<Uuid>,
    /// The workflows whose plan the act shared or published some of: the rows
    /// that moved with it, and those that stayed and why
    /// ([`PlanEffects::workflows`] on a dry run).
    pub workflows: Vec<WorkflowRowOutcome>,
    /// What happened to the authors of the moved claims and of the documents
    /// that moved with them, or on a dry run what would: a `widened` author's
    /// name becomes readable to the new audience. An undo hides it again unless
    /// something else names it ([`NarrowReport::authors`]).
    pub authors: Vec<AuthorOutcome>,
    /// A dry run whose act would go ahead; `false` when it would be refused
    /// or has nothing to move, and after an act.
    would_act: bool,
    /// Whether the act is a publicize.
    publishes: bool,
}

/// On every preview that would act, whether or not a link was left out: said
/// only when one was, it would tell the caller that something hidden is there.
const LINKS_LISTED: &str = "A link is listed only when you can read both of its ends. Links with \
                            an end you cannot read are not listed, and the act may change them \
                            too. ";

/// What a publicize preview says before the caller goes ahead.
fn publish_notice(effects: Option<&PlanEffects>) -> String {
    let mut said = String::from("Nothing was changed: this is a preview. ");
    let experiments = effects.map_or(&[][..], |e| &e.experiments_published);
    if !experiments.is_empty() {
        said.push_str(
            "Publishing also publishes the experiments in plan.effects.experiments_published, \
             with their results. ",
        );
    }
    if experiments.iter().any(|x| x.has_protocol) {
        said.push_str(
            "Where has_protocol is true, the protocol becomes public too. It may restate claims \
             that stay private: read each one first. ",
        );
    }
    if effects.is_some_and(|e| e.workflows.iter().any(WorkflowRowOutcome::publicized)) {
        said.push_str(
            "It also publishes the workflows marked publicized in plan.effects.workflows: their \
             names, goals, the id of who submitted them, their links \
             (plan.effects.edges_widened), run records and outcome reports, other people's \
             reports included (reports_by_others_named). What is added to them later, \
             generations, steps, run records and outcome reports, is public too, unless it is \
             written as private. narrow_claims does not take a published workflow back; an \
             operator does. ",
        );
        if effects.and_then(|e| e.unreadable_parts_left_out) == Some(true) {
            said.push_str(
                "Parts of these workflows that you cannot read are left out: they are not \
                 published, and this preview does not say which they are. ",
            );
        }
    }
    said.push_str(LINKS_LISTED);
    said.push_str(
        "Everyone will be able to read what is published, its earlier values included, not only \
         the current text. To go ahead, make the same call with dry_run: false.",
    );
    said
}

impl ActReport {
    /// When a workflow's rows moved: whether some of its parts (a generation,
    /// a plan claim) were left out because the caller may not read them.
    #[must_use]
    pub fn unreadable_parts_left_out(&self) -> Option<bool> {
        epigraph_db::unreadable_parts_left_out(&self.workflows)
    }

    /// Whether the act ran.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.results.iter().any(|o| o.outcome != "already_public")
            || self.workflows.iter().any(WorkflowRowOutcome::moved)
    }

    /// On a dry run, what to do next, in words; `None` after an act.
    #[must_use]
    pub fn next_step(&self, dry_run: bool) -> Option<String> {
        if !dry_run {
            return None;
        }
        let workflow = self.plan.as_ref().is_some_and(|p| p.workflow.is_some());
        if self.would_act && self.publishes {
            let effects = self.plan.as_ref().and_then(|p| p.effects.as_ref());
            return Some(publish_notice(effects));
        }
        if self.would_act {
            let revisions = if workflow {
                "A workflow is always shared with the earlier versions of its steps. "
            } else {
                "Earlier versions are included by default; hull: false leaves them out, and the \
                 shared claims' own old values are still readable then. "
            };
            return Some(format!(
                "Nothing was changed: this is a preview. {LINKS_LISTED}Before sharing with a \
                 team, know that it will be able to read the earlier values of everything shared, \
                 not only the current text. {revisions}Undoing the share ends that access. To go \
                 ahead, make the same call with dry_run: false."
            ));
        }
        let said = if self.plan.as_ref().is_some_and(|p| p.capped) {
            "Nothing was changed, and the call would be refused as it stands: it reaches more \
             claims than one call moves (plan.capped). Select or name fewer claims."
        } else if self.publishes
            && self
                .plan
                .as_ref()
                .is_some_and(|p| p.claims.is_empty() && p.boundaries.is_empty())
        {
            "Nothing was changed, and there is nothing to publish: the workflow is public already."
        } else if self
            .plan
            .as_ref()
            .is_some_and(|p| p.workflow.is_some() && p.boundaries.is_empty())
        {
            "Nothing was changed, and there is nothing to move: the team can already read the \
             whole workflow."
        } else {
            "Nothing was changed, and the call would be refused as it stands: plan.boundaries \
             lists each claim in the way and why."
        };
        Some(said.to_string())
    }
}

/// How to take a widening act back inside the undo window: the
/// `narrow_claims` call that reverses it. A merged paper or author stays merged;
/// a widened paper goes back unless something outside the group relies on it
/// (migration 570), and a widened author unless something else names it
/// (migration 516).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Undo {
    /// `narrow_claims`' `to`.
    pub to: String,
    /// `narrow_claims`' `claim_ids`: every moved claim, saved revisions
    /// included; and, when workflow rows moved, the claims of their plans that
    /// were with the team already, since a row goes home only with its plan.
    pub claim_ids: Vec<Uuid>,
    /// `narrow_claims`' `workflow_ids`: every workflow row that moved. A
    /// published row is not here: `narrow_claims` does not take one back.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub workflow_ids: Vec<Uuid>,
}

fn undo_of(act: WideningAct, claim_ids: &[Uuid], workflows: &[WorkflowRowOutcome]) -> Undo {
    Undo {
        to: act.inverse().as_str().to_string(),
        claim_ids: claim_ids.to_vec(),
        workflow_ids: workflows
            .iter()
            .filter(|w| w.moved() && !w.publicized())
            .map(|w| w.workflow_id)
            .collect(),
    }
}

/// `moved`, and what else the undo of an act has to name: the plan claims of
/// the workflow rows that moved ([`Undo::claim_ids`]).
async fn undo_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    moved: &[Uuid],
    workflows: &[WorkflowRowOutcome],
) -> Result<Vec<Uuid>, VisibilityActError> {
    let rows: Vec<Uuid> = workflows
        .iter()
        .filter(|w| w.moved() && !w.publicized())
        .map(|w| w.workflow_id)
        .collect();
    let mut ids = moved.to_vec();
    if !rows.is_empty() {
        let beside = WorkflowRepository::plan_claims_beside_rows(&mut *conn, viewer, &rows).await?;
        ids.extend(beside.into_iter().filter(|id| !moved.contains(id)));
    }
    Ok(ids)
}

/// The report of an act that ran.
async fn done(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    plan: Option<VisibilityPlan>,
    applied: Applied,
) -> Result<ActReport, VisibilityActError> {
    let Applied {
        results,
        authors,
        workflows,
    } = applied;
    let moved: Vec<Uuid> = results
        .iter()
        .filter(|o| o.outcome != "already_public")
        .map(|o| o.claim_id)
        .collect();
    let revisions_left_behind = if moved.is_empty() {
        Vec::new()
    } else {
        ClaimRepository::revisions_apart_conn(&mut *conn, viewer, &moved, true).await?
    };
    let undo_ids = undo_claims(&mut *conn, viewer, &moved, &workflows).await?;
    let undo = undo_of(act, &undo_ids, &workflows);
    let undo = (!undo.claim_ids.is_empty() || !undo.workflow_ids.is_empty()).then_some(undo);
    Ok(ActReport {
        plan,
        results,
        undo,
        revisions_left_behind,
        workflows,
        authors,
        would_act: false,
        publishes: act == WideningAct::Publicize,
    })
}

fn boundary(
    o: &VisibilityActOutcome,
    depth: u32,
    reached_from: Option<Uuid>,
    relationship: Option<String>,
) -> PlanBoundary {
    PlanBoundary {
        claim_id: o.claim_id,
        depth,
        reason: o.outcome.clone(),
        detail: o.refusal_text(),
        because_of_revision: o.revision_of,
        reached_from,
        relationship,
    }
}

/// What `act` would do on `target` for the caller on `conn` (its own stamped
/// transaction), without doing it. See the module doc, "Selections".
///
/// # Errors
/// [`VisibilityActError::Db`]: `NotFound` when the root (or an explicit id)
/// is a claim the caller cannot read or that does not exist, answered as the
/// act answers it; the definer's whole-call refusals (`VIS01`, `VIS03`); a
/// database fault.
pub async fn plan(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    target: &ActTarget,
) -> Result<VisibilityPlan, VisibilityActError> {
    let mut workflow: Option<PlannedWorkflow> = None;
    let mut atoms_taken = Vec::new();
    let plan_ids: Vec<Uuid>;
    let selection = match target {
        ActTarget::Ids(_) | ActTarget::Workflow(_) => {
            let ids = match target {
                ActTarget::Workflow(id) => {
                    let WideningAct::ShareWithTeam { group_id, .. } = act else {
                        return Err(workflow_is_share_only(act).into());
                    };
                    let found =
                        WorkflowRepository::plan_to_share(&mut *conn, viewer, *id, group_id)
                            .await?
                            .ok_or_else(|| DbError::NotFound {
                                entity: "workflow".to_string(),
                                id: *id,
                            })?;
                    let mut take = found.claims;
                    let mut left = found.atoms_used_elsewhere;
                    if take.len() + found.own_atoms.len() > MAX_ACT_CLAIMS {
                        // Capped below, whichever of them may move.
                        take.extend(found.own_atoms);
                    } else if !found.own_atoms.is_empty() {
                        let may = act.classify_for_walk(&mut *conn, &found.own_atoms).await?;
                        for atom in found.own_atoms {
                            if may.get(&atom).is_some_and(|o| accepted(&o.outcome)) {
                                take.push(atom);
                                atoms_taken.push(atom);
                            } else {
                                left.push(atom);
                            }
                        }
                    }
                    take.sort_unstable();
                    left.sort_unstable();
                    workflow = Some(PlannedWorkflow {
                        workflow_id: *id,
                        operation_atoms_left: left,
                        versions_left: Vec::new(),
                    });
                    plan_ids = take;
                    &plan_ids
                }
                ActTarget::Ids(ids) => ids,
                ActTarget::Selection(_) => unreachable!("matched above"),
            };
            let mut outcomes = act.preview(&mut *conn, ids).await?;
            if let Some(o) = outcomes.iter().find(|o| o.outcome == "not_found") {
                return Err(DbError::NotFound {
                    entity: "claim".to_string(),
                    id: o.claim_id,
                }
                .into());
            }
            if let Some(named) = &mut workflow {
                named
                    .leave_used_versions(&mut *conn, viewer, &atoms_taken, &mut outcomes)
                    .await?;
            }
            let (claims, boundaries): (Vec<_>, Vec<_>) =
                outcomes.iter().partition(|o| accepted(&o.outcome));
            return Ok(VisibilityPlan {
                selection: None,
                workflow,
                claims: claims
                    .into_iter()
                    .map(|o| PlannedClaim {
                        claim_id: o.claim_id,
                        depth: 0,
                        outcome: o.outcome.clone(),
                        revision_of: o.revision_of,
                        reached_from: None,
                        relationship: None,
                    })
                    .collect(),
                boundaries: boundaries
                    .into_iter()
                    .map(|o| PlanBoundary {
                        because_of_revision: None,
                        ..boundary(o, 0, o.revision_of, None)
                    })
                    .collect(),
                capped: ids.len() > MAX_ACT_CLAIMS,
                effects: None,
            });
        }
        ActTarget::Selection(s) => s,
    };

    let mut out = VisibilityPlan {
        selection: Some(selection.clone()),
        workflow: None,
        claims: Vec::new(),
        boundaries: Vec::new(),
        capped: false,
        effects: None,
    };
    // The root first: unreadable answers as missing, exactly as the id form.
    let mut root = act
        .classify_for_walk(&mut *conn, std::slice::from_ref(&selection.root))
        .await?;
    let Some(root) = root.remove(&selection.root) else {
        return Err(DbError::NotFound {
            entity: "claim".to_string(),
            id: selection.root,
        }
        .into());
    };
    if root.outcome == "not_found" {
        return Err(DbError::NotFound {
            entity: "claim".to_string(),
            id: selection.root,
        }
        .into());
    }
    let mut seen: HashSet<Uuid> = HashSet::from([selection.root]);
    let mut frontier: Vec<Uuid> = Vec::new();
    // A superseded root is a boundary as a superseded child is: the walk
    // neither takes it nor starts from it. (Readable: the preview found it.)
    let root_current =
        ClaimRepository::are_all_current(&mut *conn, viewer, std::slice::from_ref(&selection.root))
            .await?;
    if !root_current {
        out.boundaries.push(PlanBoundary {
            claim_id: selection.root,
            depth: 0,
            reason: NOT_CURRENT.to_string(),
            detail: Some(NOT_CURRENT_DETAIL),
            because_of_revision: None,
            reached_from: None,
            relationship: None,
        });
    } else if accepted(&root.outcome) {
        out.claims.push(PlannedClaim {
            claim_id: root.claim_id,
            depth: 0,
            outcome: root.outcome,
            revision_of: None,
            reached_from: None,
            relationship: None,
        });
        frontier.push(selection.root);
    } else {
        out.boundaries.push(boundary(&root, 0, None, None));
    }

    let types: Vec<&str> = selection.edge_types.iter().map(String::as_str).collect();
    let limit = i64::try_from(MAX_WALK_CLAIMS + 1).unwrap_or(i64::MAX);
    for depth in 1..=selection.max_depth {
        if frontier.is_empty() {
            break;
        }
        let rows = EdgeRepository::claim_neighbors_for_selection(
            &mut *conn,
            viewer,
            &frontier,
            &types,
            selection.direction.outgoing(),
            selection.direction.incoming(),
            limit,
        )
        .await?;
        if rows.len() > MAX_WALK_CLAIMS {
            out.capped = true;
            break;
        }
        // First edge to each claim not yet reached, in the read's order.
        let mut reached: Vec<(Uuid, Uuid, String)> = Vec::new();
        let mut superseded: Vec<(Uuid, Uuid, String)> = Vec::new();
        for (from, to, relationship, is_current) in rows {
            if !seen.insert(to) {
                continue;
            }
            if is_current {
                reached.push((to, from, relationship));
            } else {
                superseded.push((to, from, relationship));
            }
        }
        for (to, from, relationship) in superseded {
            out.boundaries.push(PlanBoundary {
                claim_id: to,
                depth,
                reason: NOT_CURRENT.to_string(),
                detail: Some(NOT_CURRENT_DETAIL),
                because_of_revision: None,
                reached_from: Some(from),
                relationship: Some(relationship),
            });
        }
        let ids: Vec<Uuid> = reached.iter().map(|r| r.0).collect();
        let classified = act.classify_for_walk(&mut *conn, &ids).await?;
        let mut next = Vec::new();
        for (to, from, relationship) in reached {
            let o = classified
                .get(&to)
                .cloned()
                .unwrap_or_else(|| VisibilityActOutcome {
                    claim_id: to,
                    outcome: "not_found".to_string(),
                    revision_of: None,
                });
            if accepted(&o.outcome) {
                out.claims.push(PlannedClaim {
                    claim_id: to,
                    depth,
                    outcome: o.outcome,
                    revision_of: None,
                    reached_from: Some(from),
                    relationship: Some(relationship),
                });
                next.push(to);
            } else {
                out.boundaries
                    .push(boundary(&o, depth, Some(from), Some(relationship)));
            }
        }
        if out.claims.len() > MAX_ACT_CLAIMS || seen.len() > MAX_WALK_CLAIMS {
            out.capped = true;
            break;
        }
        frontier = next;
    }
    if act.takes_revisions() && !out.capped && !out.claims.is_empty() {
        let depth_of: HashMap<Uuid, u32> =
            out.claims.iter().map(|c| (c.claim_id, c.depth)).collect();
        for o in act.preview(&mut *conn, &out.named_ids()).await? {
            if o.revision_of.is_some() && accepted(&o.outcome) {
                out.claims.push(PlannedClaim {
                    claim_id: o.claim_id,
                    depth: o
                        .revision_of
                        .and_then(|of| depth_of.get(&of).copied())
                        .unwrap_or_default(),
                    outcome: o.outcome,
                    revision_of: o.revision_of,
                    reached_from: None,
                    relationship: None,
                });
            }
        }
        // A superseded claim the walk met and the act takes as a revision is
        // not a boundary.
        let taken: HashSet<Uuid> = out.claims.iter().map(|c| c.claim_id).collect();
        out.boundaries
            .retain(|b| b.reason != NOT_CURRENT || !taken.contains(&b.claim_id));
    }
    Ok(out)
}

/// `act` on `target` for the caller on `conn`, or (`dry_run`) only its plan.
///
/// [`publicize_with_workflows`] is a publicize that also names workflows.
///
/// * An explicit id list, not a dry run: [`publicize_claims`] /
///   [`share_claims_with_team`] exactly as before, no plan.
/// * A dry run: [`plan`], and nothing changes.
/// * A workflow: [`plan`], then the act on its plan claims and its rows, all
///   or nothing. There may be no claim left to move, only rows.
/// * A selection: [`plan`], then the act on the planned claims, all or
///   nothing. Refused whole, with nothing changed, when the plan is capped or
///   when the root itself is a boundary (with the act's own refusal for it).
///
/// # Errors
/// As [`plan`] and [`publicize_claims`]; a capped selection is
/// [`RefusalKind::Input`].
pub async fn act(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    target: &ActTarget,
    reason: &str,
    dry_run: bool,
) -> Result<ActReport, VisibilityActError> {
    act_on(conn, viewer, act, target, &[], reason, dry_run).await
}

/// [`act`] with [`WideningAct::Publicize`], which also publishes the rows of
/// the workflows in `workflow_ids` (any generation of each; module doc,
/// "Publishing a workflow"). They MUST become public, whole, or nothing
/// changes; with some, `target` may be an empty id list.
///
/// # Errors
/// As [`act`]; a workflow that may not be published is refused as a claim is.
pub async fn publicize_with_workflows(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    target: &ActTarget,
    workflow_ids: &[Uuid],
    reason: &str,
    dry_run: bool,
) -> Result<ActReport, VisibilityActError> {
    let act = WideningAct::Publicize;
    // Before a claim is locked, as every edit of a plan does.
    lock_plans(&mut *conn, workflow_ids).await?;
    act_on(conn, viewer, act, target, workflow_ids, reason, dry_run).await
}

/// [`act`], and for a publicize the workflows in `rows` with it.
async fn act_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    target: &ActTarget,
    rows: &[Uuid],
    reason: &str,
    dry_run: bool,
) -> Result<ActReport, VisibilityActError> {
    if let (ActTarget::Ids(ids), false) = (target, dry_run) {
        let applied = apply(&mut *conn, viewer, act, ids, Carried::Rows(rows), reason).await?;
        return done(conn, viewer, act, None, applied).await;
    }
    let workflow = match target {
        ActTarget::Workflow(id) => {
            if !act.takes_revisions() {
                return Err(workflow_is_share_only(act).into());
            }
            if let WideningAct::ShareWithTeam { group_id, .. } = act {
                lock_workflow_share(&mut *conn, viewer, *id, group_id).await?;
            }
            Some(*id)
        }
        ActTarget::Ids(_) | ActTarget::Selection(_) => None,
    };
    let planned = plan(&mut *conn, viewer, act, target).await?;
    if dry_run {
        let mut planned = planned;
        let mut authors = Vec::new();
        let mut would_act = !planned.capped
            && (!planned.claims.is_empty() || workflow.is_some() || !rows.is_empty())
            && (matches!(target, ActTarget::Selection(_)) || planned.boundaries.is_empty())
            && !refused_at_the_root(&planned);
        if would_act {
            // Report only on the claims the act would move: an
            // `already_public` claim (someone else's, as like as not) is
            // passed to the act, which leaves it, and is no part of the
            // report. With nothing to move there is nothing to try.
            let movers = planned.movers();
            let effects = if movers.is_empty() && workflow.is_none() && rows.is_empty() {
                PlanEffects::default()
            } else {
                let (effects, would_move) = trial(
                    &mut *conn,
                    viewer,
                    act,
                    &planned.named_ids(),
                    planned
                        .workflow
                        .as_ref()
                        .map_or(Carried::Rows(rows), |w| Carried::Named(w.named())),
                    &movers,
                    reason,
                )
                .await?;
                authors = would_move;
                effects
            };
            would_act = !planned.claims.is_empty()
                || effects.workflows.iter().any(WorkflowRowOutcome::moved);
            planned.effects = Some(effects);
        }
        return Ok(ActReport {
            would_act,
            publishes: act == WideningAct::Publicize,
            plan: Some(planned),
            results: Vec::new(),
            undo: None,
            revisions_left_behind: Vec::new(),
            workflows: Vec::new(),
            authors,
        });
    }
    if planned.capped {
        return Err(DbError::Refused {
            kind: RefusalKind::Input,
            message: format!(
                "{}: refused, and nothing was changed: the selection (or the workflow's plan) \
                 reaches more than \
                 {MAX_ACT_CLAIMS} claims to move (or more than {MAX_WALK_CLAIMS} claims in \
                 all). Narrow it (max_depth, edge_types) or move part of it by claim_ids.",
                act.name()
            ),
        }
        .into());
    }
    // A plan claim that may not move refuses the whole workflow, whether or
    // not the others may.
    let named: Vec<Uuid> = if workflow.is_some() {
        planned
            .named_ids()
            .into_iter()
            .chain(planned.boundaries.iter().map(|b| b.claim_id))
            .collect()
    } else {
        planned.named_ids()
    };
    if refused_at_the_root(&planned) {
        // A superseded root is refused as such; any other, as the act refuses
        // it.
        if planned
            .boundaries
            .iter()
            .any(|b| b.depth == 0 && b.reason == NOT_CURRENT)
        {
            return Err(DbError::Refused {
                kind: RefusalKind::State,
                message: format!(
                    "{}: refused, and nothing was changed: the selection's root is superseded; \
                     select from its current version",
                    act.name()
                ),
            }
            .into());
        }
        let root: Vec<VisibilityActOutcome> = planned
            .boundaries
            .iter()
            .filter(|b| b.depth == 0)
            .map(|b| VisibilityActOutcome {
                // The revision's refusal names the revision and its claim.
                claim_id: b.because_of_revision.unwrap_or(b.claim_id),
                outcome: b.reason.clone(),
                revision_of: b.because_of_revision.map(|_| b.claim_id),
            })
            .collect();
        return Err(epigraph_db::preview_refusal(act.name(), &root)
            .unwrap_or_else(|| DbError::Refused {
                kind: RefusalKind::State,
                message: format!("{}: refused, and nothing was changed", act.name()),
            })
            .into());
    }
    let of = planned
        .workflow
        .as_ref()
        .map_or(Carried::Rows(rows), |w| Carried::Named(w.named()));
    let applied = apply(&mut *conn, viewer, act, &named, of, reason).await?;
    done(conn, viewer, act, Some(planned), applied).await
}

/// Whether the act refuses `planned` for its root: only a selection's root can
/// leave the plan with boundaries and no claim. The workflows a publicize names
/// do not go without it.
fn refused_at_the_root(planned: &VisibilityPlan) -> bool {
    planned.claims.is_empty() && planned.workflow.is_none() && !planned.boundaries.is_empty()
}

/// The refusal of a workflow target for an act that cannot carry one.
fn workflow_is_share_only(act: WideningAct) -> DbError {
    let why = match act {
        WideningAct::Publicize => "a workflow is shared with a team, not published, here",
        WideningAct::ShareWithTeam { .. } => {
            "a workflow is shared with every version of its steps; leave hull out, or true"
        }
    };
    DbError::Refused {
        kind: RefusalKind::Input,
        message: format!("{}: refused, and nothing was changed: {why}", act.name()),
    }
}

/// Run the act on `ids` (the whole plan, exactly what the act would be
/// handed) inside a savepoint, read the incident edges and the evidence of
/// `movers` (the planned claims it would move), and the edges of the workflows
/// it published, through the caller's viewer in the act's state and in the
/// state before it, and roll the savepoint back whatever happened: the dry
/// run's report of what the act would do to them ([`PlanEffects`]), naming
/// no group the caller is not in, and what the act would do to the authors. An
/// act that would fail fails the dry run with the same error, with nothing
/// changed.
async fn trial(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    ids: &[Uuid],
    workflow: Carried<'_>,
    movers: &[Uuid],
    reason: &str,
) -> Result<(PlanEffects, Vec<AuthorOutcome>), VisibilityActError> {
    let limit = i64::try_from(MAX_EFFECT_ROWS + 1).unwrap_or(i64::MAX);
    sqlx::query("SAVEPOINT epigraph_visibility_trial")
        .execute(&mut *conn)
        .await
        .map_err(DbError::from)?;
    let ran = trial_body(
        &mut *conn, viewer, act, ids, workflow, movers, reason, limit,
    )
    .await;
    // Always back to before the act, whatever it did.
    sqlx::query("ROLLBACK TO SAVEPOINT epigraph_visibility_trial")
        .execute(&mut *conn)
        .await
        .map_err(DbError::from)?;
    sqlx::query("RELEASE SAVEPOINT epigraph_visibility_trial")
        .execute(&mut *conn)
        .await
        .map_err(DbError::from)?;
    let Trial {
        edges: edges_after,
        evidence: evidence_after,
        revisions_left_behind,
        workflows,
        authors,
        undo_ids,
        mut experiments,
    } = ran?;
    // Read after the rollback, which is the state before the act: only the
    // act says which workflows it publishes.
    let edges_before = EdgeRepository::tenancy_incident_to(
        &mut *conn,
        viewer,
        movers,
        &published(&workflows),
        limit,
    )
    .await?;
    let evidence_before =
        EvidenceRepository::tenancy_for_claims(&mut *conn, viewer, movers, limit).await?;

    let mut out = PlanEffects {
        revisions_left_behind,
        undo: undo_of(act, &undo_ids, &workflows),
        unreadable_parts_left_out: epigraph_db::unreadable_parts_left_out(&workflows),
        workflows,
        truncated: edges_before.len() > MAX_EFFECT_ROWS
            || evidence_before.len() > MAX_EFFECT_ROWS
            || experiments.len() > MAX_EFFECT_ROWS,
        ..PlanEffects::default()
    };
    experiments.truncate(MAX_EFFECT_ROWS);
    out.experiments_published = experiments;
    // Classified on the stored values, THEN stripped of every group id the
    // caller is not in.
    let own = own_groups(viewer);
    let after: HashMap<Uuid, &epigraph_db::IncidentEdgeTenancy> =
        edges_after.iter().map(|e| (e.id, e)).collect();
    let tenancy_of = |e: &epigraph_db::IncidentEdgeTenancy| {
        StoredTenancy::stored(e.visibility.clone(), e.owner_group_id, e.co_owner_group_id)
    };
    for e in edges_before.iter().take(MAX_EFFECT_ROWS) {
        let before = tenancy_of(e);
        let after = after.get(&e.id).map(|a| tenancy_of(a));
        let widened = after.as_ref().is_some_and(|a| widens(&before, a));
        let planned = PlannedEdge {
            edge_id: e.id,
            source_id: e.source_id,
            source_type: e.source_type.clone(),
            target_id: e.target_id,
            target_type: e.target_type.clone(),
            relationship: e.relationship.clone(),
            before: before.withhold_foreign(&own),
            after: after.map(|a| a.withhold_foreign(&own)),
        };
        if widened {
            out.edges_widened.push(planned);
        } else {
            out.edges_kept.push(planned);
        }
    }
    let after: HashMap<Uuid, epigraph_db::EvidenceTenancy> =
        evidence_after.into_iter().map(|e| (e.id, e)).collect();
    for ev in evidence_before.into_iter().take(MAX_EFFECT_ROWS) {
        let moved = after.get(&ev.id).is_some_and(|a| {
            a.visibility != ev.visibility || a.owner_group_id != ev.owner_group_id
        });
        if moved {
            out.evidence_moved += 1;
        } else {
            out.evidence_kept.push(PlannedEvidence {
                evidence_id: ev.id,
                claim_id: ev.claim_id,
                tenancy: StoredTenancy::stored(ev.visibility, ev.owner_group_id, None)
                    .withhold_foreign(&own),
            });
        }
    }
    Ok((out, authors))
}

/// Whether an edge's audience may grow from `before` to `after`: it becomes
/// public, or a group it required (owner or co-owner) is no longer
/// required. An edge that only gains a required group narrows.
fn widens(before: &StoredTenancy, after: &StoredTenancy) -> bool {
    let public = |t: &StoredTenancy| t.visibility.as_deref() == Some("public");
    if public(before) {
        return false;
    }
    if public(after) {
        return true;
    }
    let required = |t: &StoredTenancy| -> HashSet<Uuid> {
        [t.owner_group_id, t.co_owner_group_id]
            .into_iter()
            .flatten()
            .collect()
    };
    !required(before).is_subset(&required(after))
}

/// The workflows a publicize published.
fn published(workflows: &[WorkflowRowOutcome]) -> Vec<Uuid> {
    let rows = workflows.iter().filter(|w| w.publicized());
    rows.map(|w| w.workflow_id).collect()
}

/// What [`trial_body`] read after the act.
struct Trial {
    edges: Vec<epigraph_db::IncidentEdgeTenancy>,
    evidence: Vec<epigraph_db::EvidenceTenancy>,
    revisions_left_behind: Vec<Uuid>,
    workflows: Vec<WorkflowRowOutcome>,
    authors: Vec<AuthorOutcome>,
    undo_ids: Vec<Uuid>,
    experiments: Vec<PublishedExperiment>,
}

/// [`trial`]'s act on `ids` and its reads of `movers` after, inside the
/// savepoint.
#[allow(clippy::too_many_arguments)]
async fn trial_body(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    ids: &[Uuid],
    workflow: Carried<'_>,
    movers: &[Uuid],
    reason: &str,
    limit: i64,
) -> Result<Trial, VisibilityActError> {
    let applied = apply(&mut *conn, viewer, act, ids, workflow, reason).await?;
    let rows = published(&applied.workflows);
    let edges =
        EdgeRepository::tenancy_incident_to(&mut *conn, viewer, movers, &rows, limit).await?;
    let evidence =
        EvidenceRepository::tenancy_for_claims(&mut *conn, viewer, movers, limit).await?;
    let revisions_left_behind =
        ClaimRepository::revisions_apart_conn(&mut *conn, viewer, movers, true).await?;
    let undo_ids = undo_claims(&mut *conn, viewer, movers, &applied.workflows).await?;
    let experiments = if act == WideningAct::Publicize {
        ExperimentRepository::public_of(&mut *conn, viewer, movers, limit).await?
    } else {
        Vec::new()
    };
    Ok(Trial {
        edges,
        evidence,
        revisions_left_behind,
        workflows: applied.workflows,
        authors: applied.authors,
        undo_ids,
        experiments,
    })
}

/// The workflows an act carries besides its claims.
#[derive(Debug, Clone, Copy)]
enum Carried<'a> {
    /// The rows a publicize was asked for; none for a share.
    Rows(&'a [Uuid]),
    /// The workflow a share names.
    Named(NamedWorkflow<'a>),
}

/// The workflow half of a publicize: the lineages of `rows` become public,
/// and the workflows whose plan claims it published without being asked for
/// their rows are listed as left.
async fn publicize_rows(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    results: &[VisibilityActOutcome],
    rows: &[Uuid],
    reason: &str,
) -> Result<Vec<WorkflowRowOutcome>, VisibilityActError> {
    let mut out = Vec::new();
    if !rows.is_empty() {
        let mut asked = WorkflowRepository::publicize_rows_conn(&mut *conn, rows, reason).await?;
        WorkflowRepository::name_reports_by_others(&mut *conn, viewer, &mut asked).await?;
        out = reported_rows("publicize_claims", asked, rows)?;
    }
    let published: Vec<Uuid> = results
        .iter()
        .filter(|o| o.outcome == "publicized")
        .map(|o| o.claim_id)
        .collect();
    let plans = plans_concerned(&mut *conn, viewer, &published, &[]).await?;
    if !plans.is_empty() {
        out.extend(WorkflowRepository::rows_not_public(&mut *conn, viewer, &plans).await?);
    }
    Ok(out)
}

/// The act, and what it did with the authors.
async fn apply(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    act: WideningAct,
    ids: &[Uuid],
    workflow: Carried<'_>,
    reason: &str,
) -> Result<Applied, VisibilityActError> {
    ClaimRepository::clear_author_outcomes_conn(&mut *conn).await?;
    let (rows, workflow) = match workflow {
        Carried::Rows(rows) => (rows, None),
        Carried::Named(workflow) => (&[][..], Some(workflow)),
    };
    let mut applied = match act {
        WideningAct::Publicize => {
            let results = if ids.is_empty() && !rows.is_empty() {
                Vec::new()
            } else {
                publicize_claims(&mut *conn, viewer, ids, reason).await?
            };
            Applied {
                workflows: publicize_rows(&mut *conn, viewer, &results, rows, reason).await?,
                results,
                ..Applied::default()
            }
        }
        WideningAct::ShareWithTeam { group_id, hull } => {
            share_claims_with_team(&mut *conn, viewer, ids, group_id, reason, hull, workflow)
                .await?
        }
    };
    applied.authors = ClaimRepository::author_outcomes_conn(&mut *conn).await?;
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hint of a dry run that would be refused names the reason: too many
    /// claims, or the claims in the way.
    #[test]
    fn a_dry_run_over_the_cap_says_so() {
        let report = |capped| ActReport {
            plan: Some(VisibilityPlan {
                selection: None,
                workflow: None,
                claims: Vec::new(),
                boundaries: Vec::new(),
                capped,
                effects: None,
            }),
            results: Vec::new(),
            undo: None,
            revisions_left_behind: Vec::new(),
            workflows: Vec::new(),
            authors: Vec::new(),
            would_act: false,
            publishes: false,
        };
        let hint = |capped| report(capped).next_step(true).expect("a dry run");
        assert!(hint(true).contains("plan.capped"), "{}", hint(true));
        assert!(!hint(true).contains("plan.boundaries"), "{}", hint(true));
        assert!(hint(false).contains("plan.boundaries"), "{}", hint(false));
        assert!(report(true).next_step(false).is_none());
    }

    /// The preview of an act that would go ahead warns what a share lets the
    /// team read, how to leave earlier versions out, and what ends it.
    #[test]
    fn a_preview_that_would_act_warns_about_earlier_values() {
        let preview = ActReport {
            plan: None,
            results: Vec::new(),
            undo: None,
            revisions_left_behind: Vec::new(),
            workflows: Vec::new(),
            authors: Vec::new(),
            would_act: true,
            publishes: false,
        };
        let text = preview.next_step(true).expect("a dry run");
        for part in [
            "the earlier values of everything shared",
            "included by default",
            "hull: false",
            "Undoing the share ends that access",
            "dry_run: false",
        ] {
            assert!(text.contains(part), "{part:?} is missing: {text}");
        }
    }

    /// A workflow's preview offers no `hull: false`, which its share refuses.
    #[test]
    fn a_workflow_preview_does_not_offer_to_leave_versions_out() {
        let preview = ActReport {
            plan: Some(VisibilityPlan {
                selection: None,
                workflow: Some(PlannedWorkflow {
                    workflow_id: Uuid::nil(),
                    operation_atoms_left: Vec::new(),
                    versions_left: Vec::new(),
                }),
                claims: Vec::new(),
                boundaries: Vec::new(),
                capped: false,
                effects: None,
            }),
            results: Vec::new(),
            undo: None,
            revisions_left_behind: Vec::new(),
            workflows: Vec::new(),
            authors: Vec::new(),
            would_act: true,
            publishes: false,
        };
        let text = preview.next_step(true).expect("a dry run");
        assert!(!text.contains("hull"), "{text}");
        for part in [
            "the earlier values of everything shared",
            "earlier versions of its steps",
            "Undoing the share ends that access",
            "dry_run: false",
        ] {
            assert!(text.contains(part), "{part:?} is missing: {text}");
        }
    }

    /// A revision of a revision of an atom is a version of it; a step's is not.
    #[test]
    fn versions_of_an_atom_are_found_over_any_number_of_steps() {
        let id = |n: u128| Uuid::from_u128(n);
        let row = |n: u128, of: Option<u128>| VisibilityActOutcome {
            claim_id: id(n),
            outcome: "share".to_string(),
            revision_of: of.map(Uuid::from_u128),
        };
        let rows = [
            row(1, Some(2)),
            row(2, Some(3)),
            row(3, None),
            row(4, Some(5)),
            row(5, None),
        ];
        let mut found = revisions_of(&[id(3)], &rows);
        found.sort_unstable();
        assert_eq!(found, vec![id(1), id(2)]);
    }

    /// A deadlock during the refold, which reports text, asks for a retry as
    /// one inside the definer does; any other failed refold stays one.
    #[test]
    fn a_deadlock_in_the_refold_asks_for_a_retry() {
        let text = "Beta track: Query failed: error returned from database: deadlock detected";
        assert!(matches!(
            refold_error(text.to_string()),
            VisibilityActError::Db(DbError::Refused {
                kind: RefusalKind::State,
                message,
            }) if message.contains("retry")
        ));
        assert!(matches!(
            refold_error("Beta track: no frame".to_string()),
            VisibilityActError::Cache(_)
        ));
    }
}
