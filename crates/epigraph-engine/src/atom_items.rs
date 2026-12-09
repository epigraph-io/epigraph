//! The atom evidence fold (AEF): the ONE fold of an atom's own evidence
//! (atom-level belief program, SPEC §3.3, §3.4, §4.2, §11.4).
//!
//! An atom's belief is a fold of the rows that are evidence about IT. This
//! module reads those rows ([`atom_axiom_rows`]), keys each one by its
//! canonical source ([`crate::source_dependence::item_key`]) and folds them
//! by item ([`atom_fold`]): one key's pure-support rows count once (the max),
//! its refutations are a separate item, and distinct items combine by
//! Dempster. The result is an [`EvidencedInterval`], which only [`atom_fold`]
//! can build.
//!
//! Under the default `EPIGRAPH_ATOM_FOLD=legacy` nothing on a served path
//! calls this module: the single atom-cache writer
//! [`crate::edge_factor::recompute_atom_cache`] is wired to its call sites
//! separately. Under `aef_standalone` / `aef` the framed and lens reads of
//! the atoms the mode covers fold through it
//! ([`crate::belief_query::get_framed_belief_conn_under`]).
//!
//! Rollout status: see the crate doc ([`crate`], "Atom-level belief").

use std::collections::{BTreeMap, BTreeSet, HashMap};

use uuid::Uuid;

use epigraph_db::repos::atom_axiom::{atom_input_rows, AtomInputRow};
use epigraph_db::repos::claim_role::leaf_closure_batch;
use epigraph_db::{EvidenceRepository, FrameRepository};
use epigraph_ds::{combination, measures, FocalElement, FrameOfDiscernment, MassFunction};

use crate::belief_profile::{overrides_in, BeliefProfile, FrameTier};
use crate::belief_query::FramedBeliefContext;
use crate::edge_factor::{
    effective_source_strength_profiled, resolve_hypothesis_index, CLAIM_VALIDITY_FRAME_ID,
};
use crate::sheaf::{restriction_kind_with_profile, RestrictionKind, RestrictionProfile};
use crate::source_dependence::{
    combine_with_owner_dependence, item_key, item_partition, BbaSource, ItemEvidence, ItemKey,
    KeyedBba, EDGE_FACTOR_METHOD,
};

/// Which rows of an atom's input a read takes (SPEC §3.4, §11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AxiomMode {
    /// The stage-1 served fold: evidence, edge-factor rows from atom sources,
    /// compound-source edge-factor rows while
    /// [`CompoundSourceEdges::Frozen`], `propagated_*` and `auto_cdst`.
    Display,
    /// The engine's premise input: evidence only. No `edge_factor`, no
    /// `propagated_*`, no `auto_cdst`.
    Pure,
}

/// `EPIGRAPH_COMPOUND_SOURCE_EDGES` (SPEC §6.3, §10.2): whether edge-factor
/// rows whose edge SOURCE is a compound stay in the [`AxiomMode::Display`]
/// fold. `Frozen` (the default) keeps them, read one-sided on positive
/// relationships; `Excluded` drops them from every fold.
///
/// `EPIGRAPH_ATOM_FOLD` (SPEC §10.2): which atoms the single cache writer
/// folds with the AEF. `Legacy` (the default) keeps today's per-site folds for
/// every atom, `AefStandalone` folds standalone atoms with the AEF, `Aef`
/// every atom.
///
/// Both are the [`crate::belief_modes`] types, parsed there once per process
/// (backlog 820c15f1); this process's values are [`modes`]`()`.
pub use crate::belief_modes::{AtomFold as AtomFoldMode, CompoundSourceEdges};

/// This process's belief modes, as the atom-cache writer and the other
/// engine readers act on them: [`crate::belief_modes::current`], the one read
/// of the environment.
///
/// The first call also logs every flag set to a value none of its spellings
/// match (each runs its default), once per process, under this crate's
/// target. A process that journals its modes at boot logs them there too;
/// one that does not (a job runner, a CLI bin) still warns about a typo the
/// first time it folds.
pub fn modes() -> &'static crate::belief_modes::BeliefModes {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        for flag in crate::belief_modes::unrecognised() {
            tracing::warn!(
                flag = flag.env,
                value = %flag.value,
                running = flag.running,
                "unrecognised belief mode; using the default"
            );
        }
    });
    crate::belief_modes::current()
}

/// What a row is, for the mode filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AxiomClass {
    /// Evidence about the atom: every row no other class names.
    Evidence,
    /// The author's `truth_value` seed (`combination_method =
    /// 'truth_value_seed'`).
    Seed,
    /// An edge-factor row; `compound_source` when the edge's source is a
    /// compound.
    EdgeFactor { compound_source: bool },
    /// `propagated_from_parent` / `propagated_from_neighbor`.
    Propagated,
    /// `auto_cdst`.
    AutoCdst,
}

/// One row of an atom's AEF input, on the `binary_truth` frame (index 0 =
/// TRUE), keyed and discounted.
///
/// Only [`atom_axiom_rows`] / [`atom_axiom_rows_under`] build one, from a
/// stored row of the atom, so [`atom_fold`] can only ever fold an atom's own
/// evidence: a cache value or a compound's derived value cannot be wrapped
/// as an `AxiomRow` (SPEC §3.5 / §11.4 type split). The fields are read-only:
///
/// ```compile_fail,E0451
/// use epigraph_engine::atom_items::AxiomRow;
/// let _forged = AxiomRow {
///     row_id: todo!(),
///     atom_id: todo!(),
///     key: todo!(),
///     class: todo!(),
///     coarse: todo!(),
///     bba: todo!(),
///     agent_id: todo!(),
///     owner_id: todo!(),
/// };
/// ```
#[derive(Debug, Clone)]
pub struct AxiomRow {
    row_id: Uuid,
    atom_id: Uuid,
    key: ItemKey,
    class: AxiomClass,
    coarse: MassFunction,
    bba: MassFunction,
    agent_id: Option<Uuid>,
    owner_id: Option<Uuid>,
}

impl AxiomRow {
    /// The `mass_functions` row.
    #[must_use]
    pub const fn row_id(&self) -> Uuid {
        self.row_id
    }

    /// The atom it is evidence about.
    #[must_use]
    pub const fn atom_id(&self) -> Uuid {
        self.atom_id
    }

    /// Its canonical item key (SPEC §3.3).
    #[must_use]
    pub const fn key(&self) -> &ItemKey {
        &self.key
    }

    /// Its class.
    #[must_use]
    pub const fn class(&self) -> AxiomClass {
        self.class
    }

    /// Coarsened to `binary_truth`, before the reliability discount.
    #[must_use]
    pub const fn coarse(&self) -> &MassFunction {
        &self.coarse
    }

    /// Coarsened and discounted by α under the read's lens.
    #[must_use]
    pub const fn bba(&self) -> &MassFunction {
        &self.bba
    }

    /// The agent that wrote the row (`mass_functions.source_agent_id`).
    #[must_use]
    pub const fn agent_id(&self) -> Option<Uuid> {
        self.agent_id
    }

    /// Who the row speaks for: the live human its agent acts for, else the
    /// agent itself (`None` when the row names no agent). The same-human rule
    /// of [`atom_fold`] groups items by it.
    #[must_use]
    pub const fn owner_id(&self) -> Option<Uuid> {
        self.owner_id
    }
}

/// An atom's folded evidence. Only [`atom_fold`] builds one, so a value of
/// this type is always the fold of an atom's own rows, never a cache read or
/// a compound's derived value.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidencedInterval {
    belief: f64,
    plausibility: f64,
    pignistic_prob: f64,
    pignistic_false: f64,
    mass_on_conflict: f64,
    mass_on_missing: f64,
    open_world_mass: f64,
    theta: f64,
    items: usize,
}

impl EvidencedInterval {
    /// The fold of nothing: Bel 0, Pl 1, BetP .5 (`unproven`). Also the
    /// explicit vacuous cache the single atom-cache writer stores for an atom
    /// whose AEF input a lifecycle act removed (SPEC §4.2).
    pub(crate) const fn unproven() -> Self {
        Self {
            belief: 0.0,
            plausibility: 1.0,
            // belief-profile: allow-literal (the vacuous interval's BetP on a binary frame)
            pignistic_prob: 0.5,
            // belief-profile: allow-literal (the vacuous interval's BetP on a binary frame)
            pignistic_false: 0.5,
            mass_on_conflict: 0.0,
            mass_on_missing: 0.0,
            open_world_mass: 0.0,
            theta: 1.0,
            items: 0,
        }
    }

    /// Bel(TRUE).
    #[must_use]
    pub const fn belief(&self) -> f64 {
        self.belief
    }

    /// Pl(TRUE).
    #[must_use]
    pub const fn plausibility(&self) -> f64 {
        self.plausibility
    }

    /// BetP(TRUE).
    #[must_use]
    pub const fn pignistic_prob(&self) -> f64 {
        self.pignistic_prob
    }

    /// BetP(FALSE).
    #[must_use]
    pub const fn pignistic_false(&self) -> f64 {
        self.pignistic_false
    }

    /// The conflict the fold saw.
    #[must_use]
    pub const fn mass_on_conflict(&self) -> f64 {
        self.mass_on_conflict
    }

    /// Open-world (`~`) mass left in the fold.
    #[must_use]
    pub const fn mass_on_missing(&self) -> f64 {
        self.mass_on_missing
    }

    /// Every complement (`~`) element's mass in the fold, on Bel/Pl's
    /// denominator (`epigraph_ds::measures::open_world_mass`; backlog
    /// 9ad84331). Wider than [`Self::mass_on_missing`], which is `m(Ω, ~)`.
    #[must_use]
    pub const fn open_world_mass(&self) -> f64 {
        self.open_world_mass
    }

    /// Closed-world ignorance m({TRUE, FALSE}) left in the fold.
    #[must_use]
    pub const fn theta(&self) -> f64 {
        self.theta
    }

    /// How many items were folded.
    #[must_use]
    pub const fn items(&self) -> usize {
        self.items
    }

    /// No item was folded: the atom has no AEF input (`unproven`).
    #[must_use]
    pub const fn is_unproven(&self) -> bool {
        self.items == 0
    }
}

/// The AEF input rows of each requested atom, as `viewer` sees them, in
/// `mode`, under the lens `ctx`. Reads the process's
/// [`modes`]`().compound_source_edges()`; [`atom_axiom_rows_under`] takes it
/// explicitly.
///
/// # Errors
/// A database read.
pub async fn atom_axiom_rows(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    mode: AxiomMode,
    ctx: &FramedBeliefContext,
) -> Result<HashMap<Uuid, Vec<AxiomRow>>, String> {
    atom_axiom_rows_under(
        conn,
        viewer,
        ids,
        mode,
        ctx,
        modes().compound_source_edges(),
    )
    .await
}

/// [`atom_axiom_rows`] under an explicit [`CompoundSourceEdges`] setting.
///
/// The rows come from `epigraph_db::repos::atom_axiom::atom_input_rows`
/// (every 2-hypothesis frame plus `claim_validity`; no cached combination, no
/// ingest template, no row of a compound, no `edge_factor` row whose edge the
/// viewer cannot see), and then, per claim:
///
/// 1. **Hypothesis promotion** (SPEC §11.4): a promoted hypothesis
///    (`properties.hypothesis_status = 'promoted'`) reads its
///    `research_validity` copy and no `hypothesis_assessment` row; any other
///    claim reads its `hypothesis_assessment` rows and no `error_derived`
///    `research_validity` copy. Never both.
/// 2. **Compound-source edge rows** (SPEC §6.3): dropped under
///    [`CompoundSourceEdges::Excluded`], and under `Frozen` when the edge's
///    source compound is an ancestor of the claim (the self-reference guard,
///    over the viewer's leaf closure). A kept one on a positive relationship
///    is read one-sided: its m(F) moves to Θ.
/// 3. **Seed** (ruling O16): a `truth_value_seed` row is kept only while it is
///    the claim's sole input. Decided over the rows steps 1 and 2 kept (a row
///    no fold reads is no input), and before the mode filter, so `Display`
///    and `Pure` agree on it: beside an inferred row (an atom-source
///    `edge_factor`, `propagated_*`, `auto_cdst`) the seed is dropped in both,
///    which leaves `Pure` empty there, as O16's "sole non-template input"
///    reads.
/// 4. **Mode**: [`AxiomMode::Pure`] keeps evidence and the seed only.
///
/// No derivation-scope rule applies here: these are the rows `viewer` can
/// see. The rows a CACHE folds are [`atom_cache_rows_under`]'s, which applies
/// that rule between steps 2 and 3; the rows a framed read folds are
/// [`atom_framed_rows_under`]'s, which keeps one frame's rows and applies the
/// viewer's derivation-scope rule there.
///
/// Each kept row is coarsened to `binary_truth` (a claim at hypothesis
/// index 1 of a 2-hypothesis frame has its literals swapped;
/// `claim_validity` maps supported → T, refuted → F, uncertain → Θ),
/// discounted by α = `effective_source_strength_profiled` under
/// [`FramedBeliefContext::profile_for_frame`] of the row's own frame (the
/// lens of `ctx`, with that frame's tier), and keyed by
/// [`crate::source_dependence::item_key`] over the cited evidence the viewer
/// can see. No `asserting_paper` is passed: the ingest rekey (SPEC §4.3)
/// resolves those rows' papers, so until then an `auto_wire` row is its own
/// item.
///
/// A claim with no row left is absent from the map. The frame tier of `ctx`
/// is not read: each row's own frame tier applies.
///
/// A stored row that cannot be parsed or coarsened is skipped and logged
/// (with its row id): it is no input, so it neither fails the batch nor
/// counts against a seed. The single atom-cache writer therefore folds an
/// atom's readable rows and ignores an unreadable one.
///
/// # Errors
/// A database read.
pub async fn atom_axiom_rows_under(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    mode: AxiomMode,
    ctx: &FramedBeliefContext,
    compound_source_edges: CompoundSourceEdges,
) -> Result<HashMap<Uuid, Vec<AxiomRow>>, String> {
    let kept = select_atom_rows(
        &mut *conn,
        viewer,
        ids,
        mode,
        compound_source_edges,
        RowScope::Viewer,
    )
    .await?
    .rows;
    let mut out: HashMap<Uuid, Vec<AxiomRow>> = HashMap::new();
    for row in key_and_discount(conn, viewer, kept, ctx).await? {
        out.entry(row.atom_id).or_default().push(row);
    }
    Ok(out)
}

/// The [`AxiomMode::Display`] rows a FRAMED read of each claim of `ids` on
/// `frame_id` folds (`belief_query`'s framed and lens reads under an AEF
/// mode): [`atom_axiom_rows_under`]'s steps, with two filters applied after
/// step 2 and BEFORE the seed rule (step 3):
///
/// * only the rows stored on `frame_id` (a framed read is a per-frame read);
/// * only the rows whose every derivation source `viewer` can read (the
///   evidence a row cites; for an edge-factor row, the edge and its source
///   claim), the scope every framed read folds under.
///
/// So the seed rule is decided over the rows this read folds: a seed is kept
/// while it is the sole such input, never dropped for a row on another
/// frame or a row the viewer may not fold. For a public viewer of a public
/// atom whose input is all on `frame_id`, these are the rows
/// [`atom_cache_rows_under`] admits (both scope rules admit exactly the
/// public sources there). A group member of a private source's group may fold
/// that source's rows, so the member's read can differ from the cache, as on
/// the legacy read.
///
/// # Errors
/// A database read.
pub(crate) async fn atom_framed_rows_under(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    frame_id: Uuid,
    ctx: &FramedBeliefContext,
    compound_source_edges: CompoundSourceEdges,
) -> Result<HashMap<Uuid, Vec<AxiomRow>>, String> {
    let kept = select_atom_rows(
        &mut *conn,
        viewer,
        ids,
        AxiomMode::Display,
        compound_source_edges,
        RowScope::ViewerFrame(frame_id),
    )
    .await?
    .rows;
    let mut out: HashMap<Uuid, Vec<AxiomRow>> = HashMap::new();
    for row in key_and_discount(conn, viewer, kept, ctx).await? {
        out.entry(row.atom_id).or_default().push(row);
    }
    Ok(out)
}

/// Which rows a selection keeps: what the viewer can see, what the viewer may
/// fold on one frame, or what may enter the atom's cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowScope {
    /// Every row the viewer can see ([`atom_axiom_rows_under`]).
    Viewer,
    /// A framed read's rows ([`atom_framed_rows_under`]): only the rows on
    /// this frame (the stored row's own frame) whose every derivation source
    /// the viewer can read
    /// (`epigraph_db::repos::derivation_scope::DerivationScopeRepository::viewer_derived`,
    /// the rule every framed read folds under). Both applied BEFORE the seed
    /// rule, so a seed is never dropped for input the read does not fold.
    ViewerFrame(Uuid),
    /// Only the rows that may enter the atom's CACHED belief: those whose
    /// every derivation source is at least as widely readable as the atom
    /// (`epigraph_db::repos::derivation_scope::cache_admissible_predicate`,
    /// the rule the claim cache folds under). Applied BEFORE the seed rule,
    /// so a seed dropped only because of inadmissible input is kept.
    Cache,
}

/// An atom's AEF input as the single atom-cache writer folds it
/// ([`atom_cache_rows_under`]).
#[derive(Debug, Clone, Default)]
pub struct AtomCacheRows {
    /// Per atom, the [`AxiomMode::Display`] rows that may enter its cache.
    /// An atom with none is absent.
    pub rows: HashMap<Uuid, Vec<AxiomRow>>,
    /// The atoms with AEF input as `viewer` sees it, before the
    /// derivation-scope rule: exactly those [`atom_axiom_rows_under`] returns
    /// rows for in [`AxiomMode::Display`]. An atom here and absent from
    /// `rows` has input, none of which may enter its cache.
    pub had_input: BTreeSet<Uuid>,
    /// Per atom of `had_input`, the ids of those input rows (before the
    /// derivation-scope rule): what a vacate asks
    /// `derivation_scope::cache_could_have_folded` about when none of them
    /// may enter the cache.
    pub input_rows: HashMap<Uuid, Vec<Uuid>>,
}

/// The [`AxiomMode::Display`] rows of each atom that may enter its CACHED
/// belief: [`atom_axiom_rows_under`]'s steps, with the derivation-scope rule
/// applied after step 2 and BEFORE the seed rule (step 3). So the seed rule
/// is decided over the admissible rows only: a seed beside input that may not
/// enter the cache is the atom's sole cache input and is kept, never dropped
/// for input the cache does not fold.
///
/// The scope rule does not depend on `viewer`: a group member's read and a
/// public read admit the same rows to the one cache everyone reads.
///
/// # Errors
/// A database read.
pub async fn atom_cache_rows_under(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    ctx: &FramedBeliefContext,
    compound_source_edges: CompoundSourceEdges,
) -> Result<AtomCacheRows, String> {
    let Selected {
        rows,
        had_input,
        input_rows,
    } = select_atom_rows(
        &mut *conn,
        viewer,
        ids,
        AxiomMode::Display,
        compound_source_edges,
        RowScope::Cache,
    )
    .await?;
    let mut out: HashMap<Uuid, Vec<AxiomRow>> = HashMap::new();
    for row in key_and_discount(conn, viewer, rows, ctx).await? {
        out.entry(row.atom_id).or_default().push(row);
    }
    Ok(AtomCacheRows {
        rows: out,
        had_input,
        input_rows,
    })
}

/// One row of an atom's AEF input as the drift decomposition reads it
/// (SPEC §10.4): the [`AxiomRow`] the fold reads, plus what the
/// decomposition needs to fold it the ways the fold does not (the legacy
/// source grouping, the two-sided read of a compound-source edge row, the
/// fold without attribution). Only [`atom_drift_rows`] builds one.
#[derive(Debug, Clone)]
pub struct DriftRow {
    axiom: AxiomRow,
    two_sided_bba: MassFunction,
    legacy_key: Option<crate::source_dependence::SourceKey>,
    frame_id: Uuid,
    perspective_id: Option<Uuid>,
    attributed: bool,
}

impl DriftRow {
    /// The row as the fold reads it.
    #[must_use]
    pub const fn axiom(&self) -> &AxiomRow {
        &self.axiom
    }

    /// The stored row's own frame (before coarsening).
    #[must_use]
    pub const fn frame_id(&self) -> Uuid {
        self.frame_id
    }

    /// The stored row's `perspective_id`.
    #[must_use]
    pub const fn perspective_id(&self) -> Option<Uuid> {
        self.perspective_id
    }

    /// An `attributed_v1` row (SPEC §5.3).
    #[must_use]
    pub const fn is_attributed(&self) -> bool {
        self.attributed
    }

    /// An edge-factor row whose edge's source is a compound.
    #[must_use]
    pub const fn is_compound_source(&self) -> bool {
        is_compound_source(self.axiom.class)
    }
}

/// The [`AxiomMode::Display`] rows of each atom under no lens, exactly as
/// the single atom-cache writer reads them under `compound_source_edges`
/// (derivation-scope rule included, [`atom_cache_rows_under`]), as
/// [`DriftRow`]s. Writes nothing. The wave's per-scope resync folds the
/// `ds_combined_beliefs` rows it writes from these, so no scoped row takes a
/// row the cache may not fold.
///
/// # Errors
/// A database read.
pub async fn atom_drift_rows(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    compound_source_edges: CompoundSourceEdges,
) -> Result<HashMap<Uuid, Vec<DriftRow>>, String> {
    let ctx = FramedBeliefContext::global();
    let kept = select_atom_rows(
        &mut *conn,
        viewer,
        ids,
        AxiomMode::Display,
        compound_source_edges,
        RowScope::Cache,
    )
    .await?
    .rows;
    let stored: Vec<epigraph_db::MassFunctionRow> =
        kept.iter().map(|(r, _, _)| r.row.clone()).collect();
    // In input order, one per kept row: aligned with `stored`.
    let rows = key_and_discount_two_sided(&mut *conn, viewer, kept, &ctx).await?;
    let keys = crate::source_dependence::source_keys_for_rows(&mut *conn, viewer, &stored)
        .await
        .map_err(|e| format!("evidence source_url read: {e}"))?;
    debug_assert_eq!(rows.len(), stored.len());
    debug_assert_eq!(keys.len(), stored.len());
    let mut out: HashMap<Uuid, Vec<DriftRow>> = HashMap::new();
    for (((axiom, two_sided_bba), stored), legacy_key) in rows.into_iter().zip(stored).zip(keys) {
        out.entry(axiom.atom_id).or_default().push(DriftRow {
            frame_id: stored.frame_id,
            perspective_id: stored.perspective_id,
            attributed: stored.combination_method.as_deref()
                == Some(crate::source_dependence::ATTRIBUTED_METHOD),
            axiom,
            two_sided_bba,
            legacy_key,
        });
    }
    Ok(out)
}

/// BetP(TRUE) of `rows` folded the LEGACY way, by the agent-bound
/// [`crate::source_dependence::SourceKey`] grouping of
/// [`crate::source_dependence::combine_with_source_dependence`], over the
/// rows the AEF reads (SPEC §10.4 stages (3), (3a), (3b)). `attributed_v1`
/// rows are left out (they enter at stage (4)); `two_sided` reads a positive
/// compound-source edge row with its m(F) (stage (3)) instead of one-sided
/// (stage (3a)); `with_compound_source` false drops those rows (stage (3b)).
/// No row left is the vacuous .5, as [`atom_fold`] of nothing.
///
/// # Errors
/// A Dempster step that errors.
pub fn drift_legacy_grouping_betp(
    rows: &[DriftRow],
    two_sided: bool,
    with_compound_source: bool,
) -> Result<f64, String> {
    // Each row with its legacy source key AND who it speaks for: the legacy
    // claim fold this models (`edge_factor::compute_combined_belief_over`)
    // applies the same-human rule too, so the comparison does.
    let items: Vec<(BbaSource, MassFunction)> = rows
        .iter()
        .filter(|r| !r.attributed)
        .filter(|r| with_compound_source || !r.is_compound_source())
        .map(|r| {
            let bba = if two_sided {
                r.two_sided_bba.clone()
            } else {
                r.axiom.bba.clone()
            };
            let source = BbaSource {
                agent_id: r.axiom.agent_id,
                owner_id: r.axiom.owner_id,
                source: r.legacy_key.clone(),
            };
            (source, bba)
        })
        .collect();
    if items.is_empty() {
        return Ok(EvidencedInterval::unproven().pignistic_prob());
    }
    // The legacy fold's conflict threshold, from the served profile as the
    // atom fold here takes it ([`atom_fold`]).
    let (combined, _) = combine_with_owner_dependence(
        items,
        BeliefProfile::served().combination.conflict_threshold,
    )
    .map_err(|e| format!("combine_with_owner_dependence: {e}"))?;
    Ok(measures::pignistic_probability(&combined, 0))
}

/// [`atom_fold`] of `rows`, with or without their `attributed_v1` rows
/// (SPEC §10.4 stages (3c) and (4)). With them, this is the value the single
/// atom-cache writer stores for rows read under the same setting.
///
/// # Errors
/// As [`atom_fold`].
pub fn drift_atom_fold(
    rows: &[DriftRow],
    with_attributed: bool,
) -> Result<EvidencedInterval, String> {
    let axioms: Vec<AxiomRow> = rows
        .iter()
        .filter(|r| with_attributed || !r.attributed)
        .map(|r| r.axiom.clone())
        .collect();
    atom_fold(&axioms)
}

/// [`atom_fold`] of the rows stored on `frame_id` whose `perspective_id` is
/// in `perspectives` (every row on the frame when `None`): the fold of one
/// scope's evidence on one frame, for resyncing an atom's per-frame,
/// per-scope `ds_combined_beliefs` row (SPEC §7.2), which holds the fold of
/// exactly that frame's rows in that scope. `None` when no row matches.
///
/// # Errors
/// As [`atom_fold`].
pub fn drift_scope_fold(
    rows: &[DriftRow],
    frame_id: Uuid,
    perspectives: Option<&BTreeSet<Uuid>>,
) -> Result<Option<EvidencedInterval>, String> {
    let axioms: Vec<AxiomRow> = rows
        .iter()
        .filter(|r| r.frame_id == frame_id)
        .filter(|r| {
            perspectives.is_none_or(|set| r.perspective_id.is_some_and(|p| set.contains(&p)))
        })
        .map(|r| r.axiom.clone())
        .collect();
    if axioms.is_empty() {
        return Ok(None);
    }
    atom_fold(&axioms).map(Some)
}

/// What [`select_atom_rows`] kept.
struct Selected {
    /// The kept rows, in row order.
    rows: Vec<ReadRow>,
    /// The atoms with input before the derivation-scope rule (under
    /// [`RowScope::Viewer`], the atoms of `rows`).
    had_input: BTreeSet<Uuid>,
    /// Under [`RowScope::Cache`], per atom of `had_input`, the ids of its
    /// input rows before the scope rule; empty under the other scopes.
    input_rows: HashMap<Uuid, Vec<Uuid>>,
}

/// Steps 1 to 4 of [`atom_axiom_rows_under`] (see there): the stored rows
/// some fold of `ids` reads under `mode` and `compound_source_edges`, each
/// classified and coarsened by [`read_rows`], in row order, not yet
/// discounted or keyed. Under [`RowScope::Cache`] the derivation-scope rule
/// runs between steps 2 and 3; under [`RowScope::ViewerFrame`] the frame
/// filter and the viewer's derivation-scope rule do. [`atom_cache_rows_under`] and
/// [`atom_drift_rows`] both select through this under the cache scope, so
/// the drift decomposition reads exactly the rows the single atom-cache
/// writer folds.
///
/// # Errors
/// A database read.
async fn select_atom_rows(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[Uuid],
    mode: AxiomMode,
    compound_source_edges: CompoundSourceEdges,
    scope: RowScope,
) -> Result<Selected, String> {
    let inputs = atom_input_rows(&mut *conn, viewer, ids, CLAIM_VALIDITY_FRAME_ID)
        .await
        .map_err(|e| format!("atom_input_rows: {e}"))?;
    if inputs.is_empty() {
        return Ok(Selected {
            rows: Vec::new(),
            had_input: BTreeSet::new(),
            input_rows: HashMap::new(),
        });
    }

    // Step 1, the class of each row, and its coarsening. A row that cannot be
    // read is skipped (and logged) here, before the seed rule, so it is no
    // input and never fails another row or another atom of the batch.
    let mut kept: Vec<ReadRow> = read_rows(
        inputs
            .into_iter()
            .filter(reads_this_side_of_promotion)
            .collect(),
    )?;

    // Step 2: compound-source edge rows. Under `Excluded` none is read.
    if compound_source_edges == CompoundSourceEdges::Excluded {
        kept.retain(|(_, class, _)| !is_compound_source(*class));
    }
    // The self-reference guard: a compound-source edge row whose source
    // decomposes (through the viewer's closure) into the row's own claim.
    let sources: Vec<Uuid> = kept
        .iter()
        .filter(|(_, c, _)| is_compound_source(*c))
        .filter_map(|(r, _, _)| r.edge_source_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let closures = if sources.is_empty() {
        HashMap::new()
    } else {
        leaf_closure_batch(&mut *conn, viewer, &sources)
            .await
            .map_err(|e| format!("leaf_closure_batch: {e}"))?
    };
    kept.retain(|(r, class, _)| {
        !is_compound_source(*class)
            || !r.edge_source_id.is_some_and(|s| {
                closures
                    .get(&s)
                    .is_some_and(|leaves| leaves.contains(&r.row.claim_id))
            })
    });

    match scope {
        RowScope::Viewer => {
            let rows = seed_then_mode(kept, mode);
            let had_input = rows.iter().map(|(r, _, _)| r.row.claim_id).collect();
            return Ok(Selected {
                rows,
                had_input,
                input_rows: HashMap::new(),
            });
        }
        RowScope::ViewerFrame(frame_id) => {
            // This frame's rows, then the viewer's derivation-scope rule, both
            // BEFORE the seed rule: a row on another frame, or one derived
            // from a source the viewer cannot read, is no input to this read,
            // so it must not count against the seed either (a seed dropped
            // for a hidden row would tell the viewer that the row exists).
            kept.retain(|(r, _, _)| r.row.frame_id == frame_id);
            let row_ids: Vec<Uuid> = kept.iter().map(|(r, _, _)| r.row.id).collect();
            let foldable =
                epigraph_db::repos::derivation_scope::DerivationScopeRepository::viewer_derived(
                    &mut *conn, viewer, &row_ids,
                )
                .await
                .map_err(|e| format!("derivation scope read: {e}"))?;
            kept.retain(|(r, _, _)| foldable.contains(&r.row.id));
            let rows = seed_then_mode(kept, mode);
            let had_input = rows.iter().map(|(r, _, _)| r.row.claim_id).collect();
            return Ok(Selected {
                rows,
                had_input,
                input_rows: HashMap::new(),
            });
        }
        RowScope::Cache => {}
    }

    // The atoms with input as the viewer reads them, before the scope rule,
    // and those input rows.
    let mut input_rows: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (r, _, _) in seed_then_mode(kept.clone(), mode) {
        input_rows.entry(r.row.claim_id).or_default().push(r.row.id);
    }
    let had_input: BTreeSet<Uuid> = input_rows.keys().copied().collect();
    // The derivation-scope rule (the cache scope only), BEFORE the seed rule:
    // a row the cache may not fold is no input to it, so it must not count
    // against the atom's seed either.
    let row_ids: Vec<Uuid> = kept.iter().map(|(r, _, _)| r.row.id).collect();
    let admissible =
        epigraph_db::repos::derivation_scope::DerivationScopeRepository::cache_admissible(
            &mut *conn, &row_ids,
        )
        .await
        .map_err(|e| format!("derivation scope read: {e}"))?;
    kept.retain(|(r, _, _)| admissible.contains(&r.row.id));
    Ok(Selected {
        rows: seed_then_mode(kept, mode),
        had_input,
        input_rows,
    })
}

/// Steps 3 and 4 of [`atom_axiom_rows_under`] over the rows still kept.
fn seed_then_mode(mut kept: Vec<ReadRow>, mode: AxiomMode) -> Vec<ReadRow> {
    // Step 3: the seed, over the rows some fold still reads.
    let with_other_input: BTreeSet<Uuid> = kept
        .iter()
        .filter(|(_, c, _)| *c != AxiomClass::Seed)
        .map(|(r, _, _)| r.row.claim_id)
        .collect();
    kept.retain(|(r, class, _)| {
        *class != AxiomClass::Seed || !with_other_input.contains(&r.row.claim_id)
    });

    // Step 4: the mode.
    if mode == AxiomMode::Pure {
        kept.retain(|(_, class, _)| matches!(class, AxiomClass::Evidence | AxiomClass::Seed));
    }
    kept
}

/// A stored row read for a fold: the row, its class, and its BBA coarsened to
/// `binary_truth`.
pub(crate) type ReadRow = (AtomInputRow, AxiomClass, MassFunction);

/// Classify each row and coarsen it to `binary_truth`. A row that cannot be
/// read is skipped and logged (with its row id): it is no input, so it never
/// fails another row or another claim of the batch.
///
/// # Errors
/// Only when the `binary_truth` frame itself cannot be built.
pub(crate) fn read_rows(inputs: Vec<AtomInputRow>) -> Result<Vec<ReadRow>, String> {
    let binary = binary_frame()?;
    Ok(inputs
        .into_iter()
        .filter_map(|r| match coarsen_to_binary(&r, &binary) {
            Ok(coarse) => {
                let class = classify(&r);
                Some((r, class, coarse))
            }
            Err(e) => {
                tracing::warn!(
                    row = %r.row.id,
                    claim = %r.row.claim_id,
                    error = %e,
                    "atom fold: skipping a stored BBA it cannot read"
                );
                None
            }
        })
        .collect())
}

/// Discount each read row by α under the lens of `ctx` (each row's own
/// frame's tier, [`FramedBeliefContext::profile_for_frame`]) and key it by
/// its canonical source, as `viewer` sees
/// the evidence it cites. A positive compound-source edge row is read
/// one-sided first. Rows come back in input order.
///
/// # Errors
/// A database read, or a discount that errors.
pub(crate) async fn key_and_discount(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    kept: Vec<ReadRow>,
    ctx: &FramedBeliefContext,
) -> Result<Vec<AxiomRow>, String> {
    Ok(key_and_discount_two_sided(conn, viewer, kept, ctx)
        .await?
        .into_iter()
        .map(|(row, _)| row)
        .collect())
}

/// [`key_and_discount`], each row paired with its BBA discounted by the same
/// α WITHOUT the one-sided read of a positive compound-source edge row (the
/// row's own `bba` on every other row), which the drift decomposition folds
/// at SPEC §10.4 stage (3). Rows come back in input order, one per input.
///
/// # Errors
/// As [`key_and_discount`].
async fn key_and_discount_two_sided(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    kept: Vec<ReadRow>,
    ctx: &FramedBeliefContext,
) -> Result<Vec<(AxiomRow, MassFunction)>, String> {
    if kept.is_empty() {
        return Ok(Vec::new());
    }
    // The profile each frame's rows fold under: the lens of `ctx` with that
    // frame's tier (its two dedicated keys and its `belief_profile` object),
    // resolved once per frame. The reads are best-effort like the framed
    // read's: a failed one is no override at that tier.
    let mut profiles: HashMap<Uuid, BeliefProfile> = HashMap::new();
    for frame_id in kept
        .iter()
        .map(|(r, _, _)| r.row.frame_id)
        .collect::<std::collections::BTreeSet<_>>()
    {
        let intra = FrameRepository::get_intra_evidence_locality_factor(&mut *conn, frame_id)
            .await
            .ok()
            .flatten();
        let weights = FrameRepository::get_per_frame_evidence_type_weights(&mut *conn, frame_id)
            .await
            .ok()
            .flatten();
        let frame_row = FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
            .await
            .ok()
            .flatten();
        let profile = ctx.profile_for_frame(FrameTier {
            overrides: frame_row.as_ref().and_then(|f| overrides_in(&f.properties)),
            intra_evidence_locality_factor: intra,
            evidence_type_weights: weights.as_ref(),
        });
        profiles.insert(frame_id, profile);
    }

    // The cited evidence each row's key reads, as the viewer sees it.
    let cited: Vec<Uuid> = kept
        .iter()
        .filter_map(|(r, _, _)| cited_evidence(r))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let identities = EvidenceRepository::source_identity_by_id(&mut *conn, viewer, &cited)
        .await
        .map_err(|e| format!("evidence source identity: {e}"))?;

    // Who each row speaks for (the same-human rule of `atom_fold`): its
    // agent's live human, read once for the batch, as
    // `source_dependence::bba_sources_for_rows` reads it for the claim cache.
    let agents: Vec<Uuid> = kept
        .iter()
        .filter_map(|(r, _, _)| r.row.source_agent_id)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let humans = epigraph_db::AgentRepository::humans_of(&mut *conn, &agents, true)
        .await
        .map_err(|e| format!("agent owners: {e}"))?;

    let mut out: Vec<(AxiomRow, MassFunction)> = Vec::with_capacity(kept.len());
    for (r, class, two_sided) in kept {
        let one_sided = matches!(
            class,
            AxiomClass::EdgeFactor {
                compound_source: true
            }
        ) && r
            .edge_relationship
            .as_deref()
            .is_some_and(is_positive_relationship);
        let coarse = if one_sided {
            without_disbelief(&two_sided)
        } else {
            two_sided.clone()
        };
        let profile = profiles
            .get(&r.row.frame_id)
            .ok_or_else(|| format!("no profile resolved for frame {}", r.row.frame_id))?;
        let alpha = effective_source_strength_profiled(&r.row, profile);
        let bba = combination::discount(&coarse, alpha).map_err(|e| format!("discount: {e}"))?;
        let two_sided_bba = if one_sided {
            combination::discount(&two_sided, alpha).map_err(|e| format!("discount: {e}"))?
        } else {
            bba.clone()
        };
        let cited = cited_evidence(&r);
        let evidence = cited.and_then(|id| {
            identities.get(&id).map(|i| ItemEvidence {
                id,
                doi: i.doi.clone(),
                source_url: i.source_url.clone(),
            })
        });
        let key = match (evidence, cited) {
            (Some(ev), _) => item_key(&r.row, Some(&ev), None),
            // Evidence cited only through the row's evidence perspective,
            // hidden from this viewer: PR-4's rule 3 (`ev:<id>`), exactly as
            // `item_key` keys a hidden `evidence_id`. The id is already on the
            // visible row, and rows citing that one evidence row stay one
            // source for this viewer too.
            (None, Some(id)) if r.row.evidence_id.is_none() => ItemKey::Evidence(id),
            (None, _) => item_key(&r.row, None, None),
        };
        out.push((
            AxiomRow {
                row_id: r.row.id,
                atom_id: r.row.claim_id,
                key,
                class,
                coarse,
                bba,
                agent_id: r.row.source_agent_id,
                owner_id: r
                    .row
                    .source_agent_id
                    .map(|a| humans.get(&a).copied().unwrap_or(a)),
            },
            two_sided_bba,
        ));
    }
    Ok(out)
}

/// `combination_method` of the author's `truth_value` seed
/// (`epigraph_service::ds_auto::TRUTH_VALUE_SEED_METHOD`).
const SEED_METHOD: &str = "truth_value_seed";
/// `combination_method` of the CDST auto-assessment.
const AUTO_CDST_METHOD: &str = "auto_cdst";
/// `combination_method`s of propagated BBAs.
// belief-profile: allow-literal (array length of a fixed method list)
const PROPAGATED_METHODS: [&str; 2] = ["propagated_from_parent", "propagated_from_neighbor"];
/// `combination_method` of a hypothesis' experiment-derived BBA, and of its
/// promoted `research_validity` copy.
const ERROR_DERIVED_METHOD: &str = "error_derived";
/// The frame a hypothesis is assessed on until promotion.
const HYPOTHESIS_FRAME_NAME: &str = "hypothesis_assessment";
/// The frame promotion copies a hypothesis' assessment onto.
const PROMOTED_FRAME_NAME: &str = "research_validity";

/// Step 1: a promoted hypothesis reads its promoted copy, any other claim its
/// assessment; never both. A compound's own rows (`compound_belief`) follow
/// the same rule.
pub(crate) fn reads_this_side_of_promotion(r: &AtomInputRow) -> bool {
    if r.hypothesis_promoted {
        r.frame_name != HYPOTHESIS_FRAME_NAME
    } else {
        !(r.frame_name == PROMOTED_FRAME_NAME
            && r.row.combination_method.as_deref() == Some(ERROR_DERIVED_METHOD))
    }
}

/// An edge-factor row whose edge's source is a compound.
const fn is_compound_source(class: AxiomClass) -> bool {
    matches!(
        class,
        AxiomClass::EdgeFactor {
            compound_source: true
        }
    )
}

fn classify(r: &AtomInputRow) -> AxiomClass {
    match r.row.combination_method.as_deref() {
        Some(SEED_METHOD) => AxiomClass::Seed,
        Some(AUTO_CDST_METHOD) => AxiomClass::AutoCdst,
        Some(EDGE_FACTOR_METHOD) => AxiomClass::EdgeFactor {
            compound_source: r.edge_source_is_compound,
        },
        Some(m) if PROPAGATED_METHODS.contains(&m) => AxiomClass::Propagated,
        _ => AxiomClass::Evidence,
    }
}

/// The evidence row a BBA cites: its `evidence_id`, else the evidence row
/// its slot names (`slot_kind = 'evidence'`, migration 267). A perspective
/// names no evidence row.
fn cited_evidence(r: &AtomInputRow) -> Option<Uuid> {
    r.row.evidence_id.or(r.row.evidence_slot_id())
}

/// A positive-transfer relationship (supports, corroborates, ...), by the
/// same classification the edge-factor writer uses.
fn is_positive_relationship(relationship: &str) -> bool {
    matches!(
        restriction_kind_with_profile(relationship, &RestrictionProfile::scientific()),
        RestrictionKind::Positive(_)
    )
}

fn binary_frame() -> Result<FrameOfDiscernment, String> {
    FrameOfDiscernment::new(
        BINARY_FRAME_NAME.to_string(),
        vec!["TRUE".to_string(), "FALSE".to_string()],
    )
    .map_err(|e| format!("binary frame: {e}"))
}

/// The canonical `binary_truth` frame's name.
const BINARY_FRAME_NAME: &str = "binary_truth";

/// A stored row, on `binary_truth` with index 0 = "the claim holds".
///
/// * A 2-hypothesis frame at index 0 (or with no assignment) is read as it
///   is stored. At index 1 the two hypotheses swap, in positive and
///   complement focal elements alike (a bijection, so nothing is lost).
/// * `claim_validity` {supported, refuted, uncertain} maps supported → T,
///   refuted → F and uncertain → Θ: a positive set maps to the union of its
///   images. A complement set keeps its open-world share (exact CDST):
///   complement(A) maps to the binary complement element whose positive part
///   is the image of Ω \ A, so `~` stays `~`, complement(∅) stays the
///   open-world vacuous, and complement({refuted, uncertain}) is `~{F}`
///   ("TRUE or not in the frame"), never a closed T.
fn coarsen_to_binary(
    r: &AtomInputRow,
    binary: &FrameOfDiscernment,
) -> Result<MassFunction, String> {
    let source = FrameOfDiscernment::new(r.frame_name.clone(), r.frame_hypotheses.clone())
        .map_err(|e| format!("frame {}: {e}", r.frame_name))?;
    let stored = MassFunction::from_json_masses(source.clone(), &r.row.masses)
        .map_err(|e| format!("parse stored BBA {}: {e}", r.row.id))?;
    let mut out: BTreeMap<FocalElement, f64> = BTreeMap::new();
    if r.row.frame_id == CLAIM_VALIDITY_FRAME_ID {
        let full = source.full_set();
        let image = |s: &BTreeSet<usize>| -> BTreeSet<usize> {
            s.iter()
                .flat_map(|&i| match i {
                    0 => vec![0],
                    1 => vec![1],
                    _ => vec![0, 1],
                })
                .collect()
        };
        let binary_full = binary.full_set();
        for (fe, &m) in stored.focal_elements() {
            let to = if fe.complement {
                // complement(A) is "outside A, or not in the frame": the image
                // of the frame's own part (Ω \ A), plus the open world, which
                // on binary_truth is complement(Ω₂ \ image(Ω \ A)). A = Ω
                // gives `~` (missing), A = ∅ gives the open-world vacuous.
                let inside = image(&full.difference(&fe.subset).copied().collect());
                FocalElement::negative(binary_full.difference(&inside).copied().collect())
            } else {
                FocalElement::positive(image(&fe.subset))
            };
            *out.entry(to).or_insert(0.0) += m;
        }
    } else {
        // belief-profile: allow-literal (the binary frame's hypothesis count)
        let swap = resolve_hypothesis_index(r.hypothesis_index, 2) == 1;
        for (fe, &m) in stored.focal_elements() {
            let subset = if swap {
                fe.subset.iter().map(|&i| 1 - i.min(1)).collect()
            } else {
                fe.subset.clone()
            };
            let to = FocalElement {
                subset,
                complement: fe.complement,
            };
            *out.entry(to).or_insert(0.0) += m;
        }
    }
    Ok(MassFunction::from_raw(binary.clone(), out))
}

/// The one-sided read of a frozen positive compound-source row: m(F) moves
/// to Θ, so the row can raise its target's belief and never deny it.
fn without_disbelief(m: &MassFunction) -> MassFunction {
    let frame = m.frame().clone();
    let f = FocalElement::positive(BTreeSet::from([1]));
    let theta = FocalElement::theta(&frame);
    let mut out: BTreeMap<FocalElement, f64> = BTreeMap::new();
    for (fe, &v) in m.focal_elements() {
        let to = if *fe == f { theta.clone() } else { fe.clone() };
        *out.entry(to).or_insert(0.0) += v;
    }
    MassFunction::from_raw(frame, out)
}

/// Fold ONE atom's AEF rows by item (SPEC §3.3): the rows are partitioned by
/// [`crate::source_dependence::item_partition`] (one key's pure-support rows
/// keep their max, its refutations are a separate `#neg` item, a mixed row is
/// its own item), and the items combine by Dempster with exact CDST
/// open-world semantics (`~` meets anything else as conflict, which the fold
/// normalises away and reports as the conflict it saw).
///
/// **Same-human rule.** Each item carries one row's BBA (the row
/// [`crate::source_dependence::item_partition`] kept), so it speaks for that
/// row's agent and its owner ([`AxiomRow::owner_id`]). Items of two or more
/// distinct agents of ONE owner never multiply: they are reduced by
/// [`crate::source_dependence::combine_with_owner_dependence`] (per agent a
/// Dempster fold, then Denoeux's cautious rule across the agents) before the
/// Dempster fold, as the claim cache folds them. Without sibling agents the
/// fold is the plain Dempster fold across items.
///
/// No rows is the vacuous interval, [`EvidencedInterval::is_unproven`].
///
/// At total conflict between dogmatic items (K = 1) the fold does not fail:
/// `combine_multiple` falls back to Yager's closed rule, so the conflict mass
/// goes to Θ (Bel 0, Pl 1). A derivation that must agree with this fold on
/// one leaf (D11) has to use the same K = 1 convention.
///
/// This is the fold under the served profile ([`BeliefProfile::served`]);
/// a fold under a lens takes that lens's profile through
/// [`atom_fold_under`].
///
/// # Errors
/// Rows of more than one atom, or a Dempster step that errors.
pub fn atom_fold(rows: &[AxiomRow]) -> Result<EvidencedInterval, String> {
    atom_fold_under(rows, BeliefProfile::served())
}

/// [`atom_fold`] under `profile`: the Dempster fold across items takes the
/// profile's `combination.conflict_threshold` (carried, and not consumed by
/// `combine_multiple` today, like every fold's).
///
/// # Errors
/// Rows of more than one atom, or a Dempster step that errors.
pub fn atom_fold_under(
    rows: &[AxiomRow],
    profile: &BeliefProfile,
) -> Result<EvidencedInterval, String> {
    let Some(first) = rows.first() else {
        return Ok(EvidencedInterval::unproven());
    };
    let atom = first.atom_id;
    if rows.iter().any(|r| r.atom_id != atom) {
        return Err(format!(
            "atom_fold: rows of more than one atom (first {atom})"
        ));
    }
    let items = item_partition(
        rows.iter()
            .map(|r| KeyedBba {
                row_id: r.row_id,
                atom_id: atom,
                key: r.key.clone(),
                bba: r.bba.clone(),
            })
            .collect(),
    );
    // Each item's BBA is ONE row's (the kept row of its key and side), so the
    // item speaks for that row's agent and owner. The same-human rule then
    // reduces the items of sibling agents of one owner cautiously, exactly as
    // the claim cache's fold does; with no siblings it is the Dempster fold
    // across items unchanged.
    let by_row: HashMap<Uuid, &AxiomRow> = rows.iter().map(|r| (r.row_id, r)).collect();
    let for_fold: Vec<(BbaSource, MassFunction)> = items
        .iter()
        .filter_map(|it| {
            let (kept, m) = it.kept_on(atom)?;
            let row = by_row.get(&kept);
            Some((
                BbaSource {
                    agent_id: row.and_then(|r| r.agent_id),
                    owner_id: row.and_then(|r| r.owner_id),
                    source: None,
                },
                m.clone(),
            ))
        })
        .collect();
    let n = for_fold.len();
    let (combined, conflict) =
        combine_with_owner_dependence(for_fold, profile.combination.conflict_threshold)
            .map_err(|e| format!("atom_fold: {e}"))?;
    let t = FocalElement::positive(BTreeSet::from([0]));
    Ok(EvidencedInterval {
        belief: measures::belief(&combined, &t),
        plausibility: measures::plausibility(&combined, &t),
        pignistic_prob: measures::pignistic_probability(&combined, 0),
        pignistic_false: measures::pignistic_probability(&combined, 1),
        mass_on_conflict: conflict,
        mass_on_missing: combined.mass_of_missing(),
        open_world_mass: measures::open_world_mass(&combined),
        theta: combined.mass_of(&FocalElement::theta(combined.frame())),
        items: n,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typo_never_selects_a_fold_mode() {
        for raw in ["aef ", " AEF", "Aef_Standalone", "LEGACY"] {
            assert!(AtomFoldMode::parse_value(raw).is_some(), "{raw:?}");
        }
        for raw in ["aef-standalone", "aefstandalone", "on", "true", "aef_all"] {
            assert_eq!(AtomFoldMode::parse_value(raw), None, "{raw:?}");
        }
        assert_eq!(
            CompoundSourceEdges::parse_value("excluded "),
            Some(CompoundSourceEdges::Excluded)
        );
        assert_eq!(CompoundSourceEdges::parse_value("exclude"), None);
    }

    /// Ruling O24 is ruled yes: the process settings vacate an atom whose AEF
    /// input a lifecycle act removed.
    #[test]
    fn the_process_settings_carry_ruling_o24() {
        assert!(crate::edge_factor::AtomCacheSettings::current().vacate_on_evidence_removal);
    }

    fn bba(masses: &serde_json::Value) -> MassFunction {
        MassFunction::from_json_masses(binary_frame().expect("frame"), masses).expect("bba")
    }

    /// One drift row of atom `atom`, on `frame`, with no legacy source key
    /// (each row its own legacy source) and its own item key.
    fn drift_row(
        atom: Uuid,
        frame: Uuid,
        class: AxiomClass,
        two_sided: &serde_json::Value,
        one_sided: &serde_json::Value,
        perspective_id: Option<Uuid>,
        attributed: bool,
    ) -> DriftRow {
        let row_id = Uuid::new_v4();
        DriftRow {
            axiom: AxiomRow {
                row_id,
                atom_id: atom,
                key: crate::source_dependence::ItemKey::Row(row_id),
                class,
                coarse: bba(one_sided),
                bba: bba(one_sided),
                agent_id: None,
                owner_id: None,
            },
            two_sided_bba: bba(two_sided),
            legacy_key: None,
            frame_id: frame,
            perspective_id,
            attributed,
        }
    }

    /// SPEC §10.4 stages (3), (3a), (3b): a positive compound-source edge row
    /// with disbelief mass lowers BetP(TRUE) when read two-sided (3) against
    /// one-sided (3a); excluding compound-source rows (3b) is the value
    /// without that row at all, whichever side is asked for; and an
    /// `attributed_v1` row never enters these stages (it is stage (4)).
    #[test]
    fn the_legacy_grouping_stages_read_compound_source_rows_as_their_flags_say() {
        let atom = Uuid::new_v4();
        let frame = Uuid::new_v4();
        let evidence = serde_json::json!({ "0": 0.6, "0,1": 0.4 });
        let ev = drift_row(
            atom,
            frame,
            AxiomClass::Evidence,
            &evidence,
            &evidence,
            None,
            false,
        );
        let cs = drift_row(
            atom,
            frame,
            AxiomClass::EdgeFactor {
                compound_source: true,
            },
            &serde_json::json!({ "0": 0.5, "1": 0.2, "0,1": 0.3 }),
            &serde_json::json!({ "0": 0.5, "0,1": 0.5 }),
            None,
            false,
        );
        let attributed = drift_row(
            atom,
            frame,
            AxiomClass::Evidence,
            &serde_json::json!({ "1": 0.9, "0,1": 0.1 }),
            &serde_json::json!({ "1": 0.9, "0,1": 0.1 }),
            None,
            true,
        );
        let v = |rows: &[DriftRow], two_sided, with_cs| {
            drift_legacy_grouping_betp(rows, two_sided, with_cs).expect("fold")
        };
        let both = [ev.clone(), cs.clone()];
        assert!(
            v(&both, true, true) < v(&both, false, true) - 1e-6,
            "two-sided keeps m(F), so it lowers BetP(TRUE): {} vs {}",
            v(&both, true, true),
            v(&both, false, true)
        );
        let alone = v(std::slice::from_ref(&ev), false, true);
        for two_sided in [true, false] {
            assert_eq!(v(&both, two_sided, false), alone, "excluded = absent");
        }
        let with_attr = [ev, cs, attributed];
        for (two_sided, with_cs) in [(true, true), (false, true), (false, false)] {
            assert_eq!(
                v(&with_attr, two_sided, with_cs),
                v(&both, two_sided, with_cs),
                "an attributed_v1 row is not in stages (3) to (3b)"
            );
        }
        assert_eq!(v(&[], true, true), 0.5, "no row is the vacuous .5");
    }

    /// Backlog c2ef65a0: the legacy-grouping comparison folds like the legacy
    /// claim fold it models, so two agents of one owner keep the stronger
    /// support (BetP .85 for .6 and .7) instead of Dempster's product (.94),
    /// and agents of two owners still reinforce.
    #[test]
    fn the_legacy_grouping_comparison_applies_the_same_human_rule() {
        let atom = Uuid::new_v4();
        let frame = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let by = |agent: Uuid, owner: Uuid, t: f64| {
            let m = serde_json::json!({ "0": t, "0,1": 1.0 - t });
            let mut r = drift_row(atom, frame, AxiomClass::Evidence, &m, &m, None, false);
            r.axiom.agent_id = Some(agent);
            r.axiom.owner_id = Some(owner);
            r
        };
        let (a1, a2) = (Uuid::new_v4(), Uuid::new_v4());
        let siblings = [by(a1, owner, 0.6), by(a2, owner, 0.7)];
        let v = drift_legacy_grouping_betp(&siblings, false, true).expect("fold");
        assert!((v - 0.85).abs() < 1e-9, "siblings: {v}");
        let independent = [by(a1, a1, 0.6), by(a2, a2, 0.7)];
        let v = drift_legacy_grouping_betp(&independent, false, true).expect("fold");
        assert!((v - 0.94).abs() < 1e-9, "different owners: {v}");
    }

    /// The scoped resync's selection (SPEC §7.2 per-frame rows): the fold of
    /// one frame's rows in one scope. Rows on another frame, and (for a
    /// perspective) rows of another or no perspective, do not move it; no
    /// matching row is `None`, never a vacuous fold.
    #[test]
    fn a_scope_fold_reads_one_frame_and_one_scope() {
        let atom = Uuid::new_v4();
        let (f1, f2) = (Uuid::new_v4(), Uuid::new_v4());
        let (p, q) = (Uuid::new_v4(), Uuid::new_v4());
        let m = |t: f64| serde_json::json!({ "0": t, "0,1": 1.0 - t });
        let row = |frame, t, persp| {
            drift_row(
                atom,
                frame,
                AxiomClass::Evidence,
                &m(t),
                &m(t),
                persp,
                false,
            )
        };
        let on_f1 = [row(f1, 0.7, None), row(f1, 0.4, Some(p))];
        let mut all = on_f1.to_vec();
        all.extend([
            row(f2, 0.9, None),
            row(f2, 0.2, Some(p)),
            row(f1, 0.3, Some(q)),
        ]);
        let global = |rows: &[DriftRow]| drift_scope_fold(rows, f1, None).expect("fold");
        let mut f1_all = on_f1.to_vec();
        f1_all.push(row(f1, 0.3, Some(q)));
        assert_eq!(
            global(&all).map(|i| i.pignistic_prob()),
            global(&f1_all).map(|i| i.pignistic_prob()),
            "rows on another frame do not move a frame's global fold"
        );
        let only_p = |rows: &[DriftRow]| {
            drift_scope_fold(rows, f1, Some(&BTreeSet::from([p]))).expect("fold")
        };
        assert_eq!(
            only_p(&all).map(|i| i.pignistic_prob()),
            only_p(&[row(f1, 0.4, Some(p))]).map(|i| i.pignistic_prob()),
            "a perspective's fold on a frame reads only its own rows there"
        );
        assert!(
            drift_scope_fold(&all, Uuid::new_v4(), None)
                .expect("fold")
                .is_none(),
            "no row on the frame is None"
        );
        assert!(
            drift_scope_fold(&all, f2, Some(&BTreeSet::from([q])))
                .expect("fold")
                .is_none(),
            "no row of the scope on the frame is None"
        );
    }

    #[test]
    fn every_default_is_todays_behaviour() {
        assert_eq!(AtomFoldMode::default(), AtomFoldMode::Legacy);
        assert_eq!(CompoundSourceEdges::default(), CompoundSourceEdges::Frozen);
    }
}
