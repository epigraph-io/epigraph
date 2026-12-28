//! One night of the Atlas refresh: the theme assignment, then each map's
//! incremental run (see the module documentation of [`super`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{ensure, Context};
use epigraph_atlas::atlas_flow::weigh_leaf_edges;
use epigraph_atlas_contract::{
    agent_label, Hierarchy, LevelDocument, Node, PlainNode, SCHEMA_VERSION,
};
use epigraph_db::repos::atlas_leaf::{
    assemble_leaf, AtlasLeafRepository, LeafNodeKind, LeafOutcome,
};
use epigraph_db::repos::atlas_map::{AtlasHierarchy, AtlasMap, LevelDoc, MapEpochs, NewMapRun};
use epigraph_db::repos::atlas_naming::{FinishedRun, RunLevel};
use epigraph_db::repos::seal_map_rows::SealMapRowsRepository;
use epigraph_db::{
    AtlasFlowRepository, AtlasMapRepository, AtlasMeaningRepository, AtlasNamingRepository,
    ClaimThemeRepository, Viewer,
};
use epigraph_jobs::{EpiGraphJob, PostgresJobQueue};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use super::incremental::{shape_of, to_wire, update_links, update_meaning, Shape};
use super::leaves::{contract_edges, fill_leaf, leaf_claims, leaf_shape, node_set, RenamedNames};
use super::links::{fill_cross_links, LinksReport};
use super::offbox::{read_manifest, OffBox, SplitManifest};
use super::previous::{by_theme, prev_tree, PrevTree};
use crate::atlas_layout::fill::{fill_positions, LayoutRecord, PreviousRun};
use crate::atlas_links::graph::{
    check_mirrors, counted_links, linked_claims, meaning_leaf_of, switch_targets,
};
use crate::atlas_meaning::build::UNPLACED_KEY;
use crate::atlas_meaning::docs::level_documents_with_switch;
use crate::atlas_meaning::files::ResultTheme;
use crate::atlas_meaning::tree::{
    check_tree, map_key, place_unplaced, place_unplaced_or_keep, resolve_tree, MeaningTree,
    NodeBody, ResolveStats, WireGroup, WireKind,
};
use crate::atlas_naming::backend::NameBackend;
use crate::atlas_naming::build::{read_member_texts, read_previous};
use crate::atlas_naming::name::{name_levels, plan_samples, NamingOptions, NamingRecord};

/// The `atlas_map_runs.algo` of a nightly run.
pub const NIGHTLY_ALGO: &str = "atlas-nightly/1";

/// The run `params` key recording the links tree's mirror leaves, which the
/// next night reads back ([`update_links`]'s `prev_mirrors`).
pub const MIRRORS_KEY: &str = "mirrors";

/// What the stderr line naming a committed settle's changes starts with; one
/// JSON object follows.
pub const SETTLED_RECORD: &str = "atlas_nightly: settled emptied themes:";

/// How many emptied themes one night retires at most by default
/// ([`NightOptions::max_retired_themes`]).
pub const DEFAULT_MAX_RETIRED_THEMES: usize = 25;

/// What one night was asked for.
#[derive(Debug, Clone)]
pub struct NightOptions {
    /// Only these maps; every map with a finished run when `None`.
    pub maps: Option<Vec<AtlasMap>>,
    /// Assign themes, call the model and write runs. Without it nothing is
    /// written and no model is called.
    pub apply: bool,
    /// W3's leaf node cap.
    pub cap: usize,
    /// W1's theme member cap: themes over it are reported, and split through
    /// the off-box hook when one is configured (with `apply`).
    pub theme_cap: i64,
    /// Finished runs kept per map by the prune.
    pub keep_runs: usize,
    /// The model call budget of each map.
    pub max_calls: Option<usize>,
    /// Claims per theme-assignment statement.
    pub assign_batch: i64,
    /// The most emptied themes one night retires: with more to retire it
    /// retires none, reports them and fails the night's status.
    pub max_retired_themes: usize,
    /// The off-box hook ([`super::offbox`]): W1's split of the themes over
    /// the cap, and W4's meaning tree of a theme new to a map that does not
    /// fit one leaf. Without it both are only reported. Never called
    /// without `apply`.
    pub offbox: Option<OffBox>,
    /// After a theme split commits, enqueue the `ClusterGraph` job it needs.
    /// Off by default: a whole-graph clustering run is an operator's to
    /// start, and the summary says that one is needed.
    pub enqueue_cluster_graph: bool,
}

impl Default for NightOptions {
    fn default() -> Self {
        Self {
            maps: None,
            apply: false,
            cap: epigraph_db::repos::atlas_leaf::ATLAS_LEAF_NODE_CAP,
            theme_cap: 2_000,
            keep_runs: 3,
            max_calls: None,
            assign_batch: 2_000,
            max_retired_themes: DEFAULT_MAX_RETIRED_THEMES,
            offbox: None,
            enqueue_cluster_graph: false,
        }
    }
}

/// What the contract's edge limit cut from the leaves of a theme or a map
/// ([`super::leaves::cap_leaf_edges`]): the leaves that kept only their
/// heaviest [`epigraph_atlas_contract::MAX_LEAF_EDGES`] edges, and the edges
/// left out. Counts of rows the map may draw, so the run's `params` may hold
/// them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct EdgeCut {
    capped_leaves: usize,
    dropped_edges: usize,
}

impl EdgeCut {
    fn add(&mut self, other: Self) {
        self.capped_leaves += other.capped_leaves;
        self.dropped_edges += other.dropped_edges;
    }

    fn json(self) -> Value {
        json!({"capped_leaves": self.capped_leaves, "dropped_edges": self.dropped_edges})
    }
}

/// The night's work for one theme that built.
struct BuiltTheme {
    docs: Vec<LevelDocument>,
    mirrors: Vec<Uuid>,
    /// Its "not yet placed" leaves, both hierarchies.
    unplaced: Vec<Uuid>,
    stats: Value,
    edge_cut: EdgeCut,
}

/// The previous run's two trees of one theme with the claims of its "not yet
/// placed" leaves (`recorded`, the run's [`UNPLACED_KEY`]) taken out of both,
/// so a member embedded since is placed by meaning like any new member rather
/// than kept where it waited; a tree left with no claim is none. A run with
/// no record had no such leaf.
fn previous_trees(
    prev_rows: &[&RunLevel],
    recorded: Option<&BTreeSet<Uuid>>,
) -> anyhow::Result<(Option<PrevTree>, Option<PrevTree>)> {
    let m = prev_tree(prev_rows, AtlasHierarchy::Meaning)?;
    let l = prev_tree(prev_rows, AtlasHierarchy::Links)?;
    let Some(rec) = recorded else {
        return Ok((m, l));
    };
    let waited: BTreeSet<Uuid> = [m.as_ref(), l.as_ref()]
        .into_iter()
        .flatten()
        .flat_map(|t| t.claims_of_leaves(rec))
        .collect();
    if waited.is_empty() {
        return Ok((m, l));
    }
    Ok((
        m.and_then(|t| t.without_claims(&waited)),
        l.and_then(|t| t.without_claims(&waited)),
    ))
}

enum ThemeOutcome {
    Built(BuiltTheme),
    /// A theme new to the map that does not fit one leaf, with no tree
    /// computed off the box for it (or one W4's check refused, with why).
    Unbuilt(usize, Option<Refused>),
}

/// Why W4's check refused a tree the off-box command returned.
struct Refused {
    why: String,
    /// The tree's leaves are not the theme's members now: a claim arrived or
    /// left since the export (churn; the next night computes it again).
    /// Otherwise the leaves are exactly the members and the TREE is wrong
    /// (an id that is not the minted one, a bad shape): the command is
    /// broken, and the night must say so.
    members_changed: bool,
}

/// The claims under the leaves of an off-box tree, as the tree states them
/// (unchecked).
fn leaf_claims_of(groups: &[WireGroup]) -> BTreeSet<Uuid> {
    groups
        .iter()
        .filter(|g| g.kind == WireKind::Leaf)
        .flat_map(|g| g.members.iter().flatten().copied())
        .collect()
}

fn db_hierarchy(h: Hierarchy) -> AtlasHierarchy {
    match h {
        Hierarchy::Meaning => AtlasHierarchy::Meaning,
        Hierarchy::Links => AtlasHierarchy::Links,
    }
}

fn doc_key(doc: &LevelDocument) -> (Hierarchy, Uuid) {
    match doc {
        LevelDocument::Group(g) => (g.hierarchy, g.level_id),
        LevelDocument::Leaf(l) => (l.hierarchy, l.level_id),
    }
}

fn set_run_id(doc: &mut LevelDocument, run_id: Uuid) {
    match doc {
        LevelDocument::Group(g) => g.run_id = run_id,
        LevelDocument::Leaf(l) => l.run_id = run_id,
    }
}

fn record_key((h, id): (Hierarchy, Uuid)) -> String {
    crate::atlas_layout::fill::level_key(h, id)
}

/// The documents of `tree` with each level's switch from `switch`, parsed
/// back into contract documents.
fn tree_documents(
    tree: &MeaningTree,
    labels: &BTreeMap<Uuid, String>,
    switch: &BTreeMap<Uuid, Uuid>,
) -> anyhow::Result<Vec<LevelDocument>> {
    level_documents_with_switch(tree, Uuid::nil(), labels, &|n| {
        switch
            .get(&n.id)
            .copied()
            .with_context(|| format!("level {} has no switch target", n.id))
    })?
    .into_iter()
    .map(|d| serde_json::from_value(d.payload).context("a built document does not parse"))
    .collect()
}

/// Make every leaf of `docs` real: W3's node set, W7's weighted edges and
/// the agent and evidence labels (no claim value: backlog a4fc9750 retired
/// the stored `truth_value` colour); then check every document against the
/// contract. A leaf whose edges exceed the contract's limit (in practice one
/// claim whose own attachments carry more) keeps its heaviest and the cut is
/// returned, as the cross-group link caps report theirs; so are the
/// relationship names served mapped to a contract name (backlog 9de2ebad).
async fn real_leaves(
    tx: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    rows: &epigraph_db::repos::atlas_leaf::LeafRows,
    docs: &mut [LevelDocument],
    cap: usize,
) -> anyhow::Result<(EdgeCut, RenamedNames)> {
    let mut sets = Vec::new();
    for doc in docs.iter() {
        if let LevelDocument::Leaf(l) = doc {
            sets.push(Some(node_set(rows, &leaf_claims(l), cap)?));
        } else {
            sets.push(None);
        }
    }
    let mut agents = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    for set in sets.iter().flatten() {
        for n in &set.nodes {
            match n.kind {
                LeafNodeKind::Agent => agents.insert(n.id),
                LeafNodeKind::Evidence => evidence.insert(n.id),
                LeafNodeKind::Claim => false,
            };
        }
    }
    let agents: Vec<Uuid> = agents.into_iter().collect();
    let evidence: Vec<Uuid> = evidence.into_iter().collect();
    let (agent_labels, evidence_labels) =
        AtlasLeafRepository::node_labels(tx, viewer, map, &agents, &evidence).await?;
    let mut cut = EdgeCut::default();
    let mut renamed = RenamedNames::default();
    for (doc, set) in docs.iter_mut().zip(&sets) {
        if let (LevelDocument::Leaf(l), Some(set)) = (doc, set) {
            let inputs = AtlasFlowRepository::read_flow_inputs(tx, viewer, map, set).await?;
            let fill = fill_leaf(l, set, &inputs, &agent_labels, &evidence_labels)?;
            if fill.cut > 0 {
                cut.add(EdgeCut {
                    capped_leaves: 1,
                    dropped_edges: fill.cut,
                });
            }
            renamed.add(fill.renamed);
        }
    }
    for doc in docs.iter() {
        doc.to_stored_json()
            .map_err(|v| anyhow::anyhow!("level {} breaks the contract: {v}", doc.level_id()))?;
    }
    Ok((cut, renamed))
}

/// One theme's night, on the build's snapshot (the caller runs it inside a
/// savepoint). `prev_rows` are the theme's levels in the previous run and
/// `prev_mirrors` and `prev_unplaced` that run's mirror and "not yet placed"
/// records. `computed` is the theme's meaning tree from the off-box hook, used
/// only when the theme has no previous tree and does not fit one leaf.
///
/// The members with no embedding are placed after both trees of the
/// clustered members are built and checked ([`place_unplaced`]): in "not yet
/// placed" leaves, the same claims in both hierarchies; a theme with no
/// embedded member is only that.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn build_theme(
    tx: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    theme: Uuid,
    prev_rows: &[&RunLevel],
    prev_mirrors: Option<&BTreeSet<Uuid>>,
    prev_unplaced: Option<&BTreeSet<Uuid>>,
    computed: Option<&ResultTheme>,
    cap: usize,
) -> anyhow::Result<ThemeOutcome> {
    let members = AtlasMeaningRepository::theme_members(tx, viewer, map, theme).await?;
    let unplaced = members.unembedded;
    let mut emb: BTreeMap<Uuid, Vec<f32>> = BTreeMap::new();
    for (id, text) in &members.embedded {
        let v = epigraph_embeddings::Normalizer::parse_pgvector(text)
            .with_context(|| format!("claim {id} has an unreadable embedding"))?;
        emb.insert(*id, v);
    }
    let ids: Vec<Uuid> = emb.keys().copied().collect();
    let member_set: BTreeSet<Uuid> = ids.iter().copied().collect();
    let mut all: Vec<Uuid> = ids.iter().chain(&unplaced).copied().collect();
    all.sort_unstable();
    let rows = AtlasLeafRepository::read_leaf_rows(tx, viewer, map, &all).await?;
    let (prev_m, prev_l) = previous_trees(prev_rows, prev_unplaced)?;
    if ids.is_empty() {
        let before = prev_m.as_ref().map(PrevTree::claims).unwrap_or_default();
        return unplaced_only(tx, viewer, map, theme, &unplaced, &rows, before.len(), cap).await;
    }
    let fits = |part: &[Uuid]| matches!(assemble_leaf(&rows, part, cap), Ok(LeafOutcome::Fits(_)));
    let fits_one = fits(&ids);

    let (meaning_shape, added, removed) = if fits_one {
        let before = prev_m
            .as_ref()
            .map(super::previous::PrevTree::claims)
            .unwrap_or_default();
        (
            Shape::Leaf(ids.clone()),
            member_set.difference(&before).count(),
            before.difference(&member_set).count(),
        )
    } else if let Some(p) = prev_m.as_ref() {
        let (shape, delta) = update_meaning(p, &emb);
        (
            shape.context("the theme has no member")?,
            delta.added,
            delta.removed,
        )
    } else if let Some(c) = computed {
        // The off-box tree, checked exactly as an operator's result is: every
        // id the minted one, the leaves exactly the members now. A member
        // that arrived or left since the export fails the check, and the
        // theme stays unbuilt (the next night computes it again); a tree
        // whose leaves ARE the members but that still fails is malformed,
        // which the caller reports as a failed call.
        match check_tree(map, AtlasHierarchy::Meaning, theme, &c.groups, &member_set) {
            Ok(t) => (shape_of(&t), ids.len(), 0),
            Err(e) => {
                let refused = Refused {
                    why: format!("{e:#}"),
                    members_changed: leaf_claims_of(&c.groups) != member_set,
                };
                return Ok(ThemeOutcome::Unbuilt(ids.len(), Some(refused)));
            }
        }
    } else {
        return Ok(ThemeOutcome::Unbuilt(ids.len(), None));
    };
    let wire = to_wire(map, AtlasHierarchy::Meaning, theme, &meaning_shape);
    let m_tree = check_tree(map, AtlasHierarchy::Meaning, theme, &wire, &member_set)?;
    let (m_tree, m_stats) = resolve_tree(&m_tree, &rows, cap)?;

    let links = counted_links(&rows, &member_set);
    let linked = linked_claims(&links);
    let (links_shape, l_delta) = if fits_one {
        (
            Shape::Leaf(ids.clone()),
            super::incremental::LinksDelta::default(),
        )
    } else {
        let (shape, d) = update_links(
            prev_l.as_ref(),
            prev_mirrors,
            &m_tree,
            &linked,
            &links,
            &fits,
        );
        (shape.context("the theme has no member")?, d)
    };
    let wire = to_wire(map, AtlasHierarchy::Links, theme, &links_shape);
    let l_tree = check_tree(map, AtlasHierarchy::Links, theme, &wire, &member_set)?;
    let (l_tree, mut l_stats) = resolve_tree(&l_tree, &rows, cap)?;
    let mirror_count = check_mirrors(&l_tree, &linked, &meaning_leaf_of(&m_tree))?;
    let mirrors: Vec<Uuid> = l_tree
        .leaves()
        .filter(|(n, claims)| {
            l_tree.nodes.len() > 1
                && n.parent.is_some()
                && claims.iter().any(|c| !linked.contains(c))
        })
        .map(|(n, _)| n.id)
        .collect();

    // The members with no embedding, after W5b's checks (which hold for the
    // clustered members): the same "not yet placed" leaves in both trees.
    // A refusal keeps both trees as clustered and the theme builds, its
    // members with no embedding in no leaf tonight (else the theme would be
    // carried, unchanged, every night).
    let mut m_stats = m_stats;
    let placed = place_unplaced_or_keep(
        map,
        theme,
        m_tree,
        Some(l_tree),
        &unplaced,
        &rows,
        cap,
        &mut m_stats,
        &mut l_stats,
    );
    let m_tree = placed.meaning;
    let l_tree = placed
        .links
        .context("place_unplaced_or_keep returned no links tree")?;

    let (docs, edge_cut, renamed) =
        theme_documents(tx, viewer, map, &rows, &m_tree, &l_tree, &all, cap).await?;
    let mut stats = json!({
        "members": ids.len(),
        "unembedded": unplaced.len(),
        "added": added,
        "removed": removed,
        "meaning": {"leaves": m_stats.leaves, "inner": inner(&m_tree),
                    "resplit_leaves": m_stats.resplit_leaves},
        "links": {"leaves": l_stats.leaves, "inner": inner(&l_tree),
                  "resplit_leaves": l_stats.resplit_leaves, "linked": linked.len(),
                  "mirrors": mirror_count, "joined": l_delta.joined,
                  "new_link_leaves": l_delta.new_link_leaves,
                  "new_mirrors": l_delta.new_mirrors},
        "leaf_edge_cap": edge_cut.json(),
        "leaf_relationship_names": renamed.json(),
    });
    if let Some(why) = placed.refused {
        // The report (the journal) only: a built theme's stats are not in
        // the run's params.
        stats["unplaced_refused"] = json!(why);
    }
    Ok(ThemeOutcome::Built(BuiltTheme {
        docs,
        mirrors,
        unplaced: placed.leaves,
        stats,
        edge_cut,
    }))
}

/// The inner groups of a tree.
fn inner(t: &MeaningTree) -> usize {
    t.nodes
        .iter()
        .filter(|n| matches!(n.body, NodeBody::Group(_)))
        .count()
}

/// The real level documents of one theme's two trees: the switches both ways
/// by W5's Jaccard rule (a deep meaning level leads to its best links group,
/// not the links root; W5 finding #4), the claim labels of `claims`, and
/// every leaf made real ([`real_leaves`]).
#[allow(clippy::too_many_arguments)]
async fn theme_documents(
    tx: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    rows: &epigraph_db::repos::atlas_leaf::LeafRows,
    m_tree: &MeaningTree,
    l_tree: &MeaningTree,
    claims: &[Uuid],
    cap: usize,
) -> anyhow::Result<(Vec<LevelDocument>, EdgeCut, RenamedNames)> {
    let m_switch = switch_targets(m_tree, l_tree)?;
    let l_switch = switch_targets(l_tree, m_tree)?;
    let labels = AtlasMeaningRepository::claim_labels(tx, viewer, map, claims).await?;
    let mut docs = tree_documents(m_tree, &labels, &m_switch)?;
    docs.extend(tree_documents(l_tree, &labels, &l_switch)?);
    let (edge_cut, renamed) = real_leaves(tx, viewer, map, rows, &mut docs, cap).await?;
    Ok((docs, edge_cut, renamed))
}

/// The night of a theme with no embedded member: one "not yet placed" tree in
/// each hierarchy ([`place_unplaced`]; a single root leaf when the members
/// fit one). `removed` counts the previous tree's claims, which are all gone
/// from the clustered tree.
#[allow(clippy::too_many_arguments)]
async fn unplaced_only(
    tx: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    theme: Uuid,
    unplaced: &[Uuid],
    rows: &epigraph_db::repos::atlas_leaf::LeafRows,
    removed: usize,
    cap: usize,
) -> anyhow::Result<ThemeOutcome> {
    let (mut m_stats, mut l_stats) = (ResolveStats::default(), ResolveStats::default());
    let (m_tree, mut waiting) = place_unplaced(
        map,
        AtlasHierarchy::Meaning,
        theme,
        None,
        unplaced,
        rows,
        cap,
        &mut m_stats,
    )?;
    let (l_tree, l_waiting) = place_unplaced(
        map,
        AtlasHierarchy::Links,
        theme,
        None,
        unplaced,
        rows,
        cap,
        &mut l_stats,
    )?;
    waiting.extend(l_waiting);
    let (docs, edge_cut, renamed) =
        theme_documents(tx, viewer, map, rows, &m_tree, &l_tree, unplaced, cap).await?;
    Ok(ThemeOutcome::Built(BuiltTheme {
        docs,
        mirrors: Vec::new(),
        unplaced: waiting,
        stats: json!({
            "members": 0,
            "unembedded": unplaced.len(),
            "added": 0,
            "removed": removed,
            "meaning": {"leaves": m_stats.leaves, "inner": inner(&m_tree), "resplit_leaves": 0},
            "links": {"leaves": l_stats.leaves, "inner": inner(&l_tree), "resplit_leaves": 0,
                      "linked": 0, "mirrors": 0, "joined": 0, "new_link_leaves": 0,
                      "new_mirrors": 0},
            "leaf_edge_cap": edge_cut.json(),
            "leaf_relationship_names": renamed.json(),
        }),
        edge_cut,
    }))
}

/// The previous run's documents of one theme, carried into this run when
/// the theme's update failed: both hierarchies (so every switch resolves),
/// and only if every node and every `(source, target, relationship)` of
/// every carried leaf is still in that leaf re-assembled from the rows the
/// map may draw NOW. That is the leak control: a claim, agent, evidence row
/// or edge that left the map's audience is never carried. It is a subset
/// check, not equality, so the skeleton leaves of an operator build (claims
/// only, no edges) carry on the first night too; what arrived since is
/// simply not in the carried levels.
///
/// An agent's label is not carried: it is the name the agent is shown under
/// to the map's audience now, as in a leaf built tonight. A name may be
/// changed or withdrawn while the agent stays on the map.
async fn carry_theme(
    tx: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    prev_rows: &[&RunLevel],
    cap: usize,
) -> anyhow::Result<Vec<LevelDocument>> {
    let mut docs: Vec<LevelDocument> = Vec::with_capacity(prev_rows.len());
    for r in prev_rows {
        ensure!(
            u32::try_from(r.schema_version).ok() == Some(SCHEMA_VERSION),
            "level {} is schema version {}",
            r.group_id,
            r.schema_version
        );
        docs.push(serde_json::from_value(r.payload.clone()).context("a stored level")?);
    }
    let hierarchies: BTreeSet<Hierarchy> = docs.iter().map(|d| doc_key(d).0).collect();
    ensure!(
        hierarchies.len() == 2,
        "the previous run holds one hierarchy of this theme"
    );
    let mut claims = BTreeSet::new();
    for d in &docs {
        if let LevelDocument::Leaf(l) = d {
            claims.extend(leaf_claims(l));
        }
    }
    let claims: Vec<Uuid> = claims.into_iter().collect();
    let rows = AtlasLeafRepository::read_leaf_rows(tx, viewer, map, &claims).await?;
    for d in &docs {
        let LevelDocument::Leaf(l) = d else { continue };
        let set = node_set(&rows, &leaf_claims(l), cap)
            .with_context(|| format!("leaf {} no longer assembles", l.level_id))?;
        let inputs = AtlasFlowRepository::read_flow_inputs(tx, viewer, map, &set).await?;
        let fresh_nodes: BTreeSet<Uuid> = set.nodes.iter().map(|n| n.id).collect();
        // Under the names the leaf was served with (`contract_edges`).
        let fresh_edges: BTreeSet<(Uuid, Uuid, String)> =
            contract_edges(weigh_leaf_edges(&set, &inputs))
                .0
                .into_iter()
                .map(|e| (e.source, e.target, e.relationship))
                .collect();
        let (nodes, edges) = leaf_shape(l);
        ensure!(
            nodes.is_subset(&fresh_nodes) && edges.is_subset(&fresh_edges),
            "leaf {} holds a node or an edge the map may no longer draw",
            l.level_id
        );
    }
    relabel_agents(tx, viewer, map, &mut docs).await?;
    Ok(docs)
}

/// Label every agent of `docs` with the name it is shown under to `map`'s
/// audience now.
async fn relabel_agents(
    tx: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    docs: &mut [LevelDocument],
) -> anyhow::Result<()> {
    let mut nodes: Vec<&mut PlainNode> = docs
        .iter_mut()
        .filter_map(|d| match d {
            LevelDocument::Leaf(l) => Some(l),
            LevelDocument::Group(_) => None,
        })
        .flat_map(|l| &mut l.nodes)
        .filter_map(|n| match n {
            Node::Agent(a) => Some(a),
            Node::Claim(_) | Node::Evidence(_) => None,
        })
        .collect();
    let ids: BTreeSet<Uuid> = nodes.iter().map(|a| a.id).collect();
    let ids: Vec<Uuid> = ids.into_iter().collect();
    let (names, _) = AtlasLeafRepository::node_labels(tx, viewer, map, &ids, &[]).await?;
    for a in &mut nodes {
        a.label = agent_label(a.id, names.get(&a.id).map(String::as_str));
    }
    Ok(())
}

/// The stored row of `doc`.
fn level_doc(doc: &LevelDocument) -> anyhow::Result<LevelDoc> {
    let (h, id, theme, depth, parent) = match doc {
        LevelDocument::Group(g) => (
            g.hierarchy,
            g.level_id,
            g.theme_id,
            g.depth,
            g.breadcrumbs.last().map(|b| b.level_id),
        ),
        LevelDocument::Leaf(l) => (
            l.hierarchy,
            l.level_id,
            l.theme_id,
            l.depth,
            l.breadcrumbs.last().map(|b| b.level_id),
        ),
    };
    let body = doc
        .to_stored_json()
        .map_err(|v| anyhow::anyhow!("level {id} breaks the contract: {v}"))?;
    Ok(LevelDoc {
        hierarchy: db_hierarchy(h),
        group_id: id,
        parent_group_id: parent,
        theme_id: theme,
        level: i32::from(depth),
        schema_version: i32::try_from(SCHEMA_VERSION)?,
        payload: serde_json::from_slice(&body)?,
    })
}

/// What one map's snapshot read produced.
struct MapBuild {
    prev: FinishedRun,
    prev_docs: BTreeMap<(Hierarchy, Uuid), LevelDocument>,
    prev_payloads: Vec<Value>,
    epochs: MapEpochs,
    docs: Vec<LevelDocument>,
    mirrors: Vec<Uuid>,
    unplaced: Vec<Uuid>,
    themes: Value,
    unembedded: i64,
    links: LinksReport,
    edge_cut: EdgeCut,
    texts: BTreeMap<Uuid, String>,
    names: crate::atlas_naming::name::Previous,
}

/// `computed`: meaning trees from the off-box hook, by theme.
#[allow(clippy::too_many_lines)]
async fn read_and_build(
    conn: &mut PgConnection,
    viewer: &Viewer,
    map: AtlasMap,
    cap: usize,
    computed: &BTreeMap<Uuid, ResultTheme>,
) -> anyhow::Result<Option<MapBuild>> {
    let mut tx = conn.begin().await.context("begin the build snapshot")?;
    let epochs = AtlasMapRepository::begin_build_snapshot(&mut tx, viewer, map).await?;
    let Some(prev) =
        AtlasNamingRepository::latest_finished_run(&mut tx, viewer, map, false).await?
    else {
        tx.rollback().await.ok();
        return Ok(None);
    };
    let levels = AtlasNamingRepository::run_levels(&mut tx, viewer, map, prev.id).await?;
    let mut prev_docs = BTreeMap::new();
    let mut prev_payloads = Vec::with_capacity(levels.len());
    for l in &levels {
        ensure!(
            u32::try_from(l.schema_version).ok() == Some(SCHEMA_VERSION),
            "run {} holds a level of schema version {}; this nightly reads version {SCHEMA_VERSION}",
            prev.id,
            l.schema_version
        );
        let doc: LevelDocument =
            serde_json::from_value(l.payload.clone()).context("a stored level does not parse")?;
        prev_docs.insert(doc_key(&doc), doc);
        prev_payloads.push(l.payload.clone());
    }
    let prev_mirrors: Option<BTreeSet<Uuid>> = prev
        .params
        .get(MIRRORS_KEY)
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .context("params.mirrors is not a list of ids")?;
    let prev_unplaced: Option<BTreeSet<Uuid>> = prev
        .params
        .get(UNPLACED_KEY)
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .with_context(|| format!("params.{UNPLACED_KEY} is not a list of ids"))?;
    let prev_by_theme = by_theme(&levels);
    // Every theme with a current member, also one with no embedded member
    // (drawn as one "not yet placed" tree).
    let themes = AtlasMeaningRepository::theme_ids_on_map(&mut tx, viewer, map).await?;

    let mut docs = Vec::new();
    let mut mirrors = Vec::new();
    let mut unplaced = Vec::new();
    let mut edge_cut = EdgeCut::default();
    let (mut built, mut carried, mut dropped, mut unbuilt) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let empty: Vec<&RunLevel> = Vec::new();
    for theme in themes {
        let rows = prev_by_theme.get(&theme).unwrap_or(&empty);
        let mut sp = tx.begin().await.context("begin a theme savepoint")?;
        let outcome = build_theme(
            &mut sp,
            viewer,
            map,
            theme,
            rows,
            prev_mirrors.as_ref(),
            prev_unplaced.as_ref(),
            computed.get(&theme),
            cap,
        )
        .await;
        match outcome {
            Ok(ThemeOutcome::Built(b)) => {
                sp.commit().await.context("release a theme savepoint")?;
                docs.extend(b.docs);
                mirrors.extend(b.mirrors);
                unplaced.extend(b.unplaced);
                edge_cut.add(b.edge_cut);
                built.push(json!({"theme_id": theme, "stats": b.stats}));
            }
            Ok(ThemeOutcome::Unbuilt(n, why)) => {
                sp.rollback().await.context("roll back a theme savepoint")?;
                let mut row = json!({"theme_id": theme, "members": n,
                    "reason": "new to the map and over one leaf: configure the off-box hook \
                               (--offbox-command) or build it with atlas_meaning and atlas_links \
                               (operator)"});
                if let Some(r) = why {
                    row["offbox_tree_refused"] = json!(r.why);
                    row["offbox_members_changed"] = json!(r.members_changed);
                }
                unbuilt.push(row);
            }
            Err(e) => {
                sp.rollback().await.context("roll back a theme savepoint")?;
                let error = format!("{e:#}");
                let mut sp = tx.begin().await.context("begin a carry savepoint")?;
                match carry_theme(&mut sp, viewer, map, rows, cap).await {
                    Ok(kept) => {
                        sp.commit().await.context("release a carry savepoint")?;
                        let ids: BTreeSet<(Hierarchy, Uuid)> = kept.iter().map(doc_key).collect();
                        if let Some(pm) = &prev_mirrors {
                            mirrors.extend(
                                pm.iter().filter(|m| ids.contains(&(Hierarchy::Links, **m))),
                            );
                        }
                        if let Some(pu) = &prev_unplaced {
                            unplaced.extend(pu.iter().filter(|u| {
                                ids.contains(&(Hierarchy::Meaning, **u))
                                    || ids.contains(&(Hierarchy::Links, **u))
                            }));
                        }
                        docs.extend(kept);
                        carried.push(json!({"theme_id": theme, "error": error}));
                    }
                    Err(why) => {
                        sp.rollback().await.context("roll back a carry savepoint")?;
                        dropped.push(json!({"theme_id": theme, "error": error,
                                            "not_carried": format!("{why:#}")}));
                    }
                }
            }
        }
    }
    // The cross-group links, once every theme is final (built or carried)
    // and before the layout, which pulls linked children together from the
    // sibling bundles. Recomputed for every level from the snapshot's edges:
    // a carried level's targets may name a group whose id has changed, and
    // its counts must follow the map's edge rule as it stands now. The
    // result is deterministic, so only levels a changed link or group passes
    // through change.
    let drawn: Vec<Uuid> = docs
        .iter()
        .filter_map(|d| match d {
            LevelDocument::Leaf(l) => Some(leaf_claims(l)),
            LevelDocument::Group(_) => None,
        })
        .flatten()
        .collect::<BTreeSet<Uuid>>()
        .into_iter()
        .collect();
    let raw = AtlasLeafRepository::map_claim_links(&mut tx, viewer, map, &drawn).await?;
    let links = fill_cross_links(&mut docs, &raw)?;
    // Every theme's, also one carried, dropped or unbuilt: the claims in "not
    // yet placed" leaves rather than clustered (or in no leaf, for a theme
    // that did not build).
    let unembedded =
        AtlasMeaningRepository::unembedded_members_on_map(&mut tx, viewer, map).await?;
    let plan = plan_samples(&docs)?;
    let texts = read_member_texts(&mut tx, viewer, map, &plan).await?;
    let names = read_previous(&mut tx, viewer, map).await?;
    tx.rollback().await.context("end the build snapshot")?;
    Ok(Some(MapBuild {
        prev,
        prev_docs,
        prev_payloads,
        epochs,
        docs,
        mirrors,
        unplaced,
        themes: json!({"built": built, "carried": carried, "dropped": dropped, "unbuilt": unbuilt}),
        unembedded,
        links,
        edge_cut,
        texts,
        names,
    }))
}

/// One map's night (see the module documentation of [`super`]). Returns the
/// map's report.
///
/// # Errors
/// A database error, a previous run the nightly cannot read, or a write the
/// contract refuses. A theme that fails is NOT an error (it is carried or
/// dropped and reported).
#[allow(clippy::too_many_lines)]
pub async fn night_for_map(
    conn: &mut PgConnection,
    viewer: &Viewer,
    backend: &dyn NameBackend,
    map: AtlasMap,
    opts: &NightOptions,
) -> anyhow::Result<Value> {
    let skipped = || {
        json!({"map": map_key(map), "status": "skipped",
            "reason": "no finished run: build the map with atlas_meaning and atlas_links first"})
    };
    let Some(mut b) = read_and_build(conn, viewer, map, opts.cap, &BTreeMap::new()).await? else {
        return Ok(skipped());
    };
    // The off-box hook: a theme new to the map that does not fit one leaf
    // gets its meaning tree computed off the box (no transaction open), and
    // the map is read and built again with it, so it is built tonight.
    let mut offbox_report = Value::Null;
    let unbuilt = unbuilt_theme_ids(&b.themes);
    if let (Some(off), false) = (&opts.offbox, unbuilt.is_empty()) {
        if opts.apply {
            match off
                .meaning_trees(conn, viewer, map, &unbuilt, opts.cap)
                .await
            {
                Ok(doc) => {
                    let computed: BTreeMap<Uuid, ResultTheme> =
                        doc.themes.into_iter().map(|t| (t.theme_id, t)).collect();
                    // Only `unbuilt` was needed from the first build: free it
                    // before the second, so two whole-map builds are never
                    // held at once.
                    drop(b);
                    let Some(again) =
                        read_and_build(conn, viewer, map, opts.cap, &computed).await?
                    else {
                        return Ok(skipped());
                    };
                    b = again;
                    let left = unbuilt_theme_ids(&b.themes);
                    let malformed = malformed_offbox_trees(&b.themes);
                    offbox_report = if malformed.is_empty() {
                        json!({"status": "computed", "themes": unbuilt, "still_unbuilt": left})
                    } else {
                        // Leaves exactly the members, yet W4's check refused
                        // the tree: the command is broken (not churn), so the
                        // call failed and the night's alert must fire.
                        json!({"status": "failed", "themes": unbuilt, "still_unbuilt": left,
                               "malformed": malformed,
                               "error": "the off-box command returned trees W4's check refuses \
                                         although their leaves are exactly the members (see \
                                         offbox_tree_refused)"})
                    };
                }
                Err(e) => {
                    offbox_report = json!({"status": "failed", "themes": unbuilt,
                                           "error": format!("{e:#}")});
                }
            }
        } else {
            offbox_report = json!({"status": "dry_run", "would_compute": unbuilt});
        }
    }
    let MapBuild {
        prev,
        prev_docs,
        prev_payloads,
        epochs,
        mut docs,
        mirrors,
        unplaced,
        themes,
        unembedded,
        links,
        edge_cut,
        texts,
        names,
    } = b;

    // Positions: W6, warm from the previous run.
    let previous_layout = PreviousRun::new(&prev.params, prev_payloads);
    let fill =
        fill_positions(&mut docs, Some(&previous_layout)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let prev_layout = LayoutRecord::from_params(&prev.params).unwrap_or_default();
    let relaid: Vec<&String> = fill
        .record
        .hashes
        .iter()
        .filter(|(k, h)| prev_layout.hashes.get(*k) != Some(*h))
        .map(|(k, _)| k)
        .collect();

    // Names: W8, no transaction open while the model runs.
    let plan = plan_samples(&docs)?;
    let (naming, naming_report) = name_levels(
        &mut docs,
        &plan,
        &texts,
        &names,
        backend,
        NamingOptions {
            max_calls: opts.max_calls,
            call_model: opts.apply,
        },
    )?;
    let prev_keys: BTreeSet<String> = NamingRecord::from_params(&prev.params)?
        .map(|r| r.keys.into_values().collect())
        .unwrap_or_default();
    let renamed: Vec<&String> = naming
        .keys
        .iter()
        .filter(|(_, k)| !prev_keys.contains(*k))
        .map(|(l, _)| l)
        .collect();

    // Unchanged: every level equal to the previous run's (with its run id),
    // the same level set, and the same snapshot epochs.
    let mut same = docs.len() == prev_docs.len();
    if same {
        for doc in &docs {
            let mut d = doc.clone();
            set_run_id(&mut d, prev.id);
            if prev_docs.get(&doc_key(doc)) != Some(&d) {
                same = false;
                break;
            }
        }
    }
    let unchanged = same && epochs == prev.epochs;
    let mut report = json!({
        "map": map_key(map),
        "from_run": prev.id,
        "levels": docs.len(),
        "themes": themes,
        "unembedded_members": unembedded,
        "links": links,
        "leaf_edge_cap": edge_cut.json(),
        "layout": {"computed": fill.computed, "warm_started": fill.warm_started,
                   "reused": fill.reused, "relaid": relaid},
        "naming": {"report": naming_report, "renamed": renamed},
        "documents_unchanged": same,
        "epochs_unchanged": epochs == prev.epochs,
    });
    if !offbox_report.is_null() {
        report["offbox"] = offbox_report;
    }
    if !opts.apply {
        report["status"] = json!("dry_run");
        report["would_write"] = json!(!unchanged);
        return Ok(report);
    }
    if unchanged {
        report["status"] = json!("unchanged");
        return Ok(report);
    }

    let mut params = json!({
        "hierarchies": ["meaning", "links"],
        "cap": opts.cap,
        "nightly_from_run": prev.id,
        "themes": report["themes"].clone(),
        "unembedded_members": unembedded,
        "links": links,
        "leaf_edge_cap": edge_cut.json(),
        MIRRORS_KEY: mirrors,
        UNPLACED_KEY: unplaced,
    });
    // Errors stay in the report (the journal), not in a row the map's
    // readers can read: keep only the theme ids in the run's params.
    for k in ["carried", "dropped", "unbuilt"] {
        let ids: Vec<Value> = params["themes"][k]
            .as_array()
            .map(|a| a.iter().map(|t| t["theme_id"].clone()).collect())
            .unwrap_or_default();
        params["themes"][k] = json!(ids);
    }
    params["themes"]["built"] = json!(params["themes"]["built"].as_array().map_or(0, Vec::len));
    fill.record
        .write_into(&mut params)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    params["naming"] = serde_json::to_value(&naming)?;

    let mut tx = conn.begin().await.context("begin the run write")?;
    AtlasMapRepository::lock_map_for_publish(&mut tx, map).await?;
    let latest = AtlasNamingRepository::latest_finished_run(&mut tx, viewer, map, false)
        .await?
        .map(|r| r.id);
    if latest != Some(prev.id) {
        tx.rollback().await.ok();
        report["status"] = json!("superseded");
        report["note"] = json!(format!(
            "a newer run ({latest:?}) was published since the build read {}; nothing was \
             written, the next night builds from it",
            prev.id
        ));
        return Ok(report);
    }
    let run_id = AtlasMapRepository::write_run(
        &mut tx,
        &NewMapRun {
            map,
            algo: NIGHTLY_ALGO.to_string(),
            params,
            epochs,
        },
    )
    .await?;
    for doc in &mut docs {
        set_run_id(doc, run_id);
        AtlasMapRepository::put_level(&mut tx, run_id, &level_doc(doc)?).await?;
    }
    SealMapRowsRepository::clear_atlas_run_since_conn(&mut tx, viewer, map, run_id, epochs).await?;
    AtlasMapRepository::finish_run(&mut tx, run_id).await?;
    let pruned = AtlasMapRepository::prune_runs(&mut tx, map, opts.keep_runs).await?;
    tx.commit().await.context("commit the run")?;
    report["status"] = json!("written");
    report["run_id"] = json!(run_id);
    report["pruned_runs"] = json!(pruned);
    Ok(report)
}

/// The ids of the `unbuilt` themes of a map's theme report.
fn unbuilt_theme_ids(themes: &Value) -> Vec<Uuid> {
    themes["unbuilt"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|t| serde_json::from_value(t["theme_id"].clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// The `unbuilt` themes of a map's theme report whose off-box tree W4's
/// check refused although its leaves were exactly the members (a malformed
/// tree, not churn).
fn malformed_offbox_trees(themes: &Value) -> Vec<Value> {
    themes["unbuilt"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|t| t["offbox_members_changed"] == json!(false))
                .map(|t| t["theme_id"].clone())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a report holds a failed off-box call.
fn offbox_failed(report: &Value) -> bool {
    report["offbox"]["status"] == "failed"
}

/// The themes a seal left with no centroid, re-seeded or retired
/// ([`ClaimThemeRepository::settle_seal_emptied_themes`]), or without `apply`
/// only listed. A failure is reported and wrote nothing; the maps do not
/// depend on it.
///
/// What a settle changed is also printed to stderr (the journal) as soon as
/// it has committed, ids only, so the record does not depend on the rest of
/// the night reaching its summary.
async fn settle_emptied(conn: &mut PgConnection, viewer: &Viewer, opts: &NightOptions) -> Value {
    let max = opts.max_retired_themes;
    if !opts.apply {
        return match ClaimThemeRepository::seal_emptied_themes(conn).await {
            Ok(t) => json!({"status": "dry_run", "would_reseed": t.reseed,
                            "would_retire": t.retire, "over_limit": t.retire.len() > max,
                            "max_retired_themes": max, "kept_3072": t.kept_3072,
                            "unrecorded": t.unrecorded}),
            Err(e) => json!({"status": "failed", "error": format!("{e:#}")}),
        };
    }
    match ClaimThemeRepository::settle_seal_emptied_themes(conn, viewer, max).await {
        Ok(t) => {
            if !(t.reseeded.is_empty() && t.retired.is_empty() && t.unthemed_claims.is_empty()) {
                let record = json!({"reseeded": t.reseeded, "retired": t.retired,
                                    "unthemed_claims": t.unthemed_claims});
                eprintln!("{SETTLED_RECORD} {record}");
            }
            let mut report = json!({"status": "applied", "reseeded": t.reseeded,
                                    "retired": t.retired, "unthemed_claims": t.unthemed_claims,
                                    "kept_3072": t.kept_3072, "unrecorded": t.unrecorded});
            if !t.over_limit.is_empty() {
                report["status"] = json!("over_limit");
                report["not_retired"] = json!(t.over_limit);
                report["max_retired_themes"] = json!(max);
            }
            report
        }
        Err(e) => json!({"status": "failed", "error": format!("{e:#}")}),
    }
}

/// Enqueue the clustering run a committed theme split needs (backlog 30633061)
/// for `drain_jobs`, unless one is already pending (it will read the split
/// too; one already RUNNING may not, and does not count). The parameters are
/// `theme_cap_split.py`'s `REBUILD_STEPS`' own. The row allows ONE attempt: a
/// run that failed is an operator's to repeat, not the queue's.
async fn enqueue_rebuild(conn: &mut PgConnection) -> Value {
    let job = EpiGraphJob::ClusterGraph {
        resolution: 1.0,
        retain_runs: 3,
    };
    let enqueued = match job.into_job() {
        Ok(row) => PostgresJobQueue::enqueue_unique_pending_on(conn, row.with_max_retries(1))
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    match enqueued {
        Ok(Some(id)) => json!({"status": "enqueued", "job_id": id.as_uuid()}),
        Ok(None) => json!({"status": "already_pending"}),
        Err(e) => json!({"status": "failed", "error": e}),
    }
}

/// The steps that rebuild what a theme split leaves stale, in order:
/// `theme_cap_split.py`'s `REBUILD_STEPS`.
pub const REBUILD_STEPS: [&str; 4] = [
    r#"enqueue_job --job '{"ClusterGraph":{"resolution":1.0,"retain_runs":3}}' --unique"#,
    "drain_jobs",
    "python3 scripts/label_themes_llm.py --neighborhoods",
    "atlas_layout --apply",
];

/// The summary's `themes.rebuild`: the splits no clustering run has covered
/// yet (its neighbourhoods included, `split_parts_without_newer_run`),
/// whichever night or operator made them, or `None` when there is none.
/// It is read from the database, so it is reported every night until the run
/// exists and not only on the night of the split.
async fn rebuild_still_needed(conn: &mut PgConnection) -> anyhow::Result<Option<Value>> {
    let parts = ClaimThemeRepository::split_parts_without_newer_run(conn).await?;
    let Some((_, _, since)) = parts.first() else {
        return Ok(None);
    };
    let touched: BTreeSet<String> = parts
        .iter()
        .flat_map(|(part, parent, _)| [part.to_string(), parent.clone()])
        .collect();
    Ok(Some(json!({"status": "needed",
                   "since": since,
                   "touched_theme_ids": touched,
                   "rebuild_next": REBUILD_STEPS})))
}

/// `(theme, members)` rows as the summary lists them.
fn listed(themes: &[(Uuid, i64)]) -> Vec<Value> {
    themes
        .iter()
        .map(|(t, n)| json!({"theme_id": t, "members": n}))
        .collect()
}

/// The manifest at `path` when its split committed: the new themes it names
/// are in the database. The script writes it before its commit, so the file
/// alone does not say.
async fn committed_split(
    conn: &mut PgConnection,
    path: &Path,
) -> anyhow::Result<Option<SplitManifest>> {
    let Some(m) = read_manifest(path)? else {
        return Ok(None);
    };
    let there = ClaimThemeRepository::existing_split_parts(conn, &m.parents, &m.parts).await?;
    Ok((!there.is_empty()).then_some(m))
}

/// W1's split of `ids` (all over the theme cap) through the off-box hook, and
/// what a committed one needs next: its parents and parts have stale or no
/// graph neighbourhoods and layout positions until they are rebuilt, which is
/// reported (`rebuild`), and with [`NightOptions::enqueue_cluster_graph`] the
/// first step is enqueued. Returns the summary's `themes.split` and
/// whether every step worked; nothing here ends the night.
async fn split_over_cap(
    conn: &mut PgConnection,
    viewer: &Viewer,
    off: &OffBox,
    ids: &[Uuid],
    opts: &NightOptions,
) -> (Value, bool) {
    let theme_cap = opts.theme_cap;
    let run = match off.split_themes(ids, theme_cap).await {
        Ok(run) => run,
        Err(e) => {
            let error = format!("{e:#}");
            return (
                json!({"status": "failed", "error": error, "committed": false}),
                false,
            );
        }
    };
    let mut ok = true;
    let mut split = match run.report {
        // The script's own status: "applied", or "nothing to split" when no
        // exported theme needed (or could take) a split.
        Ok(r) => json!({"status": r["status"].as_str().unwrap_or("applied"), "report": r}),
        Err(e) => {
            ok = false;
            json!({"status": "failed", "error": format!("{e:#}")})
        }
    };
    // Whether it committed is read from its manifest and the database, not
    // from its exit: a script may fail, or be killed, after its commit.
    match committed_split(conn, &run.manifest).await {
        Ok(Some(m)) => {
            split["committed"] = json!(true);
            split["rebuild"] = json!({"status": "needed",
                                      "touched_theme_ids": m.touched_theme_ids,
                                      "rebuild_next": m.rebuild_next});
            if opts.enqueue_cluster_graph {
                let job = enqueue_rebuild(conn).await;
                ok &= job["status"] != "failed";
                split["cluster_graph"] = job;
            }
        }
        Ok(None) => {
            split["committed"] = json!(false);
            if split["status"] == "applied" {
                ok = false;
                split["committed_error"] =
                    json!("the script reports a split, but the database holds none of its parts");
            }
        }
        Err(e) => {
            ok = false;
            split["committed"] = json!("unknown");
            split["committed_error"] = json!(format!("{e:#}"));
            split["manifest"] = json!(run.manifest);
        }
    }
    match AtlasMeaningRepository::themes_over_member_cap(conn, viewer, theme_cap).await {
        Ok(left) => split["still_over_cap"] = json!(listed(&left)),
        Err(e) => {
            ok = false;
            split["still_over_cap_error"] = json!(format!("{e:#}"));
        }
    }
    (split, ok)
}

/// The whole night: the theme assignment (and, with the off-box hook, W1's
/// split of the themes over the cap), then every map. Returns the summary
/// and whether every map succeeded and every configured off-box call worked
/// (a failure is reported and the night goes on).
///
/// # Errors
/// A database error in the theme assignment (before any map is built).
pub async fn run_night(
    conn: &mut PgConnection,
    viewer: &Viewer,
    backend: &dyn NameBackend,
    opts: &NightOptions,
) -> anyhow::Result<(Value, bool)> {
    ensure!(
        opts.keep_runs >= 1,
        "keep at least one finished run per map"
    );
    ensure!(
        opts.assign_batch >= 1,
        "the assignment batch must be at least 1"
    );
    let mut ok = true;
    // 0. The themes a seal left with no centroid (backlog 288801f8), before
    //    the assignment, so a re-seeded one takes claims tonight, and before
    //    the maps are read, so no map is built over a retired one.
    let emptied = settle_emptied(conn, viewer, opts).await;
    ok &= emptied["status"] != "failed" && emptied["status"] != "over_limit";
    // 1. Themes: assign new claims to the nearest existing theme, each batch
    //    committed before any build snapshot is taken.
    let unthemed = AtlasMeaningRepository::unthemed_embedded_count(conn, viewer).await?;
    let mut assigned = 0_i64;
    if opts.apply {
        for _ in 0..100_000 {
            let n =
                ClaimThemeRepository::assign_unthemed_batch(&mut *conn, viewer, opts.assign_batch)
                    .await?;
            assigned += n;
            if n == 0 {
                break;
            }
        }
    }
    // A failed read is reported, not returned: the summary still says what the
    // steps above committed, and no theme is split.
    let (over_cap, over_cap_error) =
        match AtlasMeaningRepository::themes_over_member_cap(conn, viewer, opts.theme_cap).await {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(format!("{e:#}"))),
        };
    let mut themes = json!({
        "seal_emptied": emptied,
        "unthemed_embedded": unthemed,
        "assigned": assigned,
        "over_cap": listed(&over_cap),
        "theme_cap": opts.theme_cap,
    });
    if let Some(e) = over_cap_error {
        ok = false;
        themes["over_cap_error"] = json!(e);
    }
    // 1b. W1's split of the themes over the cap, through the off-box hook,
    //     BEFORE the maps are read: the new parts are new themes, which the
    //     map step then builds (through the same hook) tonight.
    match opts.offbox.as_ref().filter(|o| o.theme_cap_split.is_some()) {
        Some(_) if over_cap.is_empty() => {}
        Some(off) if opts.apply => {
            let ids: Vec<Uuid> = over_cap.iter().map(|(t, _)| *t).collect();
            let (split, worked) = split_over_cap(conn, viewer, off, &ids, opts).await;
            ok &= worked;
            themes["split"] = split;
        }
        Some(_) => {
            themes["split"] = json!({"status": "dry_run",
                "would_split": over_cap.iter().map(|(t, _)| *t).collect::<Vec<_>>()});
        }
        None => {
            themes["note"] = json!(
                "themes over the cap are not split: configure the off-box hook \
                 (--offbox-command, --theme-cap-split) or run W1's theme_cap_split \
                 (operator, off-box compute)"
            );
        }
    }
    // 1c. What an earlier split, or tonight's, still needs.
    match rebuild_still_needed(conn).await {
        Ok(Some(rebuild)) => themes["rebuild"] = rebuild,
        Ok(None) => {}
        Err(e) => {
            ok = false;
            themes["rebuild_error"] = json!(format!("{e:#}"));
        }
    }

    // 2. Maps.
    let maps = match &opts.maps {
        Some(m) => m.clone(),
        None => AtlasMapRepository::maps_with_finished_runs(conn, viewer).await?,
    };
    let mut reports = Vec::with_capacity(maps.len());
    for map in maps {
        match night_for_map(conn, viewer, backend, map, opts).await {
            Ok(r) => {
                ok &= !offbox_failed(&r);
                reports.push(r);
            }
            Err(e) => {
                ok = false;
                reports.push(json!({"map": map_key(map), "status": "failed",
                                    "error": format!("{e:#}")}));
            }
        }
    }
    Ok((
        json!({"applied": opts.apply, "themes": themes, "maps": reports, "ok": ok}),
        ok,
    ))
}

/// The record keys of `docs` (W6/W8 spelling), for a caller comparing runs.
#[must_use]
pub fn level_keys(docs: &[LevelDocument]) -> BTreeSet<String> {
    docs.iter().map(|d| record_key(doc_key(d))).collect()
}

/// Whether two stored payload sets are equal as documents, with `run_id`
/// ignored.
///
/// # Errors
/// A payload that does not parse.
pub fn same_documents(a: &[Value], b: &[Value]) -> anyhow::Result<bool> {
    let norm = |v: &[Value]| -> anyhow::Result<BTreeMap<(Hierarchy, Uuid), LevelDocument>> {
        v.iter()
            .map(|p| {
                let mut d: LevelDocument = serde_json::from_value(p.clone())?;
                set_run_id(&mut d, Uuid::nil());
                Ok((doc_key(&d), d))
            })
            .collect()
    };
    Ok(norm(a)? == norm(b)?)
}
