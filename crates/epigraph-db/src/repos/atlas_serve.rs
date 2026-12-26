//! The serving reads of the per-team Atlas maps (Atlas W10, backlog 083c97b9):
//! which maps a viewer can see, each map's theme roots, which leaf holds a
//! claim, and which of a leaf's nodes the viewer's session can read.
//!
//! One level is [`crate::AtlasMapRepository::level_for_viewer`] (W2); this
//! module holds the reads around it. Every statement runs on the caller's
//! viewer-stamped connection and is spliced on the viewer, with row security
//! beneath, so a non-member's session finds nothing of a team map whatever it
//! asks for.
//!
//! # Staleness
//!
//! Each read that names a run reports the run's `nothing_left` flag (W2's
//! `left_n` counters: no row left the map's readable set for somewhere not
//! public since the build). What to do with it is the route's decision; none
//! of these functions returns an epoch counter.
//!
//! # The payload
//!
//! The theme-roots and claim-to-leaf reads look into the stored W10a v1
//! documents (`schema_version = 1`): a root's `name`, `switch.level_id` and
//! its children's `claim_count` (or its claim nodes, when the root is itself a
//! leaf), and a leaf's claim nodes. A document of another version is skipped,
//! never misread.
//!
//! # The co-owned overlay
//!
//! [`AtlasServeRepository::co_owned_leaf_edges`] is the one read here that
//! adds to a stored document rather than filtering it. A team map never bakes
//! in an edge co-owned by two teams (row security lets only members of BOTH
//! read it, and a map draws an edge only when its whole audience may), so a
//! member of both teams gets, at request time and on top of the leaf they are
//! served, the co-owned edges of that team's map whose two ends the leaf
//! already draws. The read takes the viewer's own session as the audience
//! (row security beneath, the edge splice in the statement), never a map's.
//!
//! What it reaches is narrow. The edge trigger (`epigraph_edges_tenancy`)
//! co-owns an edge when its two ends are private to two different groups, and
//! no single team map draws both of those ends, so such an edge (an argument
//! from a claim of team A to a claim of team B) is still drawn nowhere: the
//! overlay adds edges, never nodes. It reaches only a co-owned edge whose
//! stored tenancy is narrower than its endpoints' meet, which can arise from
//! the trigger's no-widening arm (a co-owned edge re-pointed onto two public
//! claims) or from an operator narrowing that kept a co-owner. Drawing the
//! cross-team case needs nodes of another team on a leaf, which is open work.
//!
//! The read is best-effort and bounded: it runs inside its own nested
//! transaction under a local `statement_timeout`, which is always rolled
//! back, so a slow or failing overlay leaves the caller's read usable and the
//! caller serves the stored leaf.

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::atlas_flow::{EvidenceMassRow, FlowInputs};
use crate::repos::atlas_leaf::{
    LeafCounts, LeafEdge, LeafEdgeOrigin, LeafNode, LeafNodeKind, LeafNodeSet,
};
use crate::repos::atlas_map::{AtlasHierarchy, AtlasMap};
use crate::visibility::Viewer;

/// The world group: the owner of the public map's rows.
const WORLD_GROUP: Uuid = Uuid::nil();

/// The level schema version these reads look into.
const LEVEL_SCHEMA_VERSION: i32 = 1;

/// The latest finished run of one map, as a viewer may read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedRun {
    pub map: AtlasMap,
    pub run_id: Uuid,
    pub finished_at: DateTime<Utc>,
    /// No row left the map's readable set for somewhere not public since
    /// the build's snapshot ([`crate::MapLevel::nothing_left`]).
    pub nothing_left: bool,
    /// The team group's display name (a team map whose group row the viewer
    /// reads); `None` for the public map.
    pub label: Option<String>,
}

/// One theme root (a level-0 document) of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeRoot {
    pub theme_id: Uuid,
    pub hierarchy: AtlasHierarchy,
    /// The root level's group id.
    pub group_id: Uuid,
    /// The root's name: the theme's name on this map, or `None` until named.
    pub name: Option<String>,
    /// The root's `switch.level_id`: the other hierarchy's root of the theme.
    pub switch_level_id: Option<Uuid>,
    /// Claims under the root, as stored: its children's `claim_count`
    /// summed, or its claim nodes when the root is a leaf.
    pub claim_count: i64,
}

/// The serving reads. See the module documentation.
pub struct AtlasServeRepository;

/// The co-owned edges one viewer reads among a served leaf's nodes, with what
/// weighing them needs: [`AtlasServeRepository::co_owned_leaf_edges`].
///
/// `set` holds one [`LeafEdge`] per stored row (origin
/// [`LeafEdgeOrigin::Stored`] with that row's id), pointing the way the row
/// points, sorted by (source, target, relationship), and the nodes they join
/// (its counts are those of the edges and nodes; it is no built leaf, so
/// nothing is capped); `inputs` holds each claim-to-claim row's
/// stored strength and the mass rows behind each evidence-to-claim row that
/// the viewer's session reads. `epigraph_atlas::atlas_flow::weigh_leaf_edges`
/// turns the pair into contract edges, collapsing rows by (source, target,
/// lower-cased relationship) as for a stored leaf.
#[derive(Debug, Clone, PartialEq)]
pub struct CoOwnedLeafEdges {
    pub set: LeafNodeSet,
    pub inputs: FlowInputs,
}

impl CoOwnedLeafEdges {
    fn empty() -> Self {
        Self {
            set: LeafNodeSet {
                nodes: Vec::new(),
                edges: Vec::new(),
                capped: Vec::new(),
                counts: LeafCounts::default(),
            },
            inputs: FlowInputs::default(),
        }
    }
}

/// One co-owned edge row as the overlay read selects it.
type OverlayRow = (
    Uuid,
    String,
    Uuid,
    String,
    Uuid,
    String,
    Option<serde_json::Value>,
);

/// One mass row as the overlay read selects it.
type OverlayMassRow = (
    Uuid,
    Uuid,
    Uuid,
    Uuid,
    Option<i32>,
    Option<i32>,
    serde_json::Value,
);

type RunRow = (Uuid, Uuid, String, DateTime<Utc>, bool, Option<String>);

fn parse_hierarchy(s: &str) -> Option<AtlasHierarchy> {
    match s {
        "meaning" => Some(AtlasHierarchy::Meaning),
        "links" => Some(AtlasHierarchy::Links),
        _ => None,
    }
}

impl AtlasServeRepository {
    /// The latest finished run of every map the viewer's session can read
    /// (their team and community maps, and the public map), each with its
    /// `nothing_left` flag and label. One statement:
    /// `atlas_map_runs_latest_idx` per map, the two epoch rows, the group.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn served_runs(
        conn: &mut PgConnection,
        viewer: &Viewer,
    ) -> Result<Vec<ServedRun>, DbError> {
        let sql = viewer.splice(
            "WITH latest AS ( \
                 SELECT DISTINCT ON (r.owner_group_id, r.visibility) \
                        r.id, r.owner_group_id, r.visibility, r.finished_at, \
                        r.map_left_epoch, r.public_left_epoch \
                   FROM atlas_map_runs r \
                  WHERE r.finished_at IS NOT NULL \
                    /* {VISIBILITY:r} */ \
                  ORDER BY r.owner_group_id, r.visibility, r.finished_at DESC, r.id DESC \
             ) \
             SELECT latest.id, latest.owner_group_id, latest.visibility::text, \
                    latest.finished_at, \
                    ( latest.map_left_epoch = COALESCE(e.left_n, 0) \
                      AND COALESCE(latest.public_left_epoch = p.left_n, false) ) AS nothing_left, \
                    g.display_name \
               FROM latest \
               LEFT JOIN readable_set_epochs e \
                 ON e.owner_group_id = latest.owner_group_id /* {VISIBILITY:e} */ \
               LEFT JOIN readable_set_epochs p \
                 ON p.owner_group_id = $1 AND p.visibility = 'public' /* {VISIBILITY:p} */ \
               LEFT JOIN groups g \
                 ON g.id = latest.owner_group_id AND latest.visibility = 'group' \
              ORDER BY latest.visibility = 'public', g.display_name NULLS LAST, latest.owner_group_id",
            2,
        );
        let mut q = sqlx::query_as::<_, RunRow>(&sql).bind(WORLD_GROUP);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&mut *conn).await?;
        Ok(rows
            .into_iter()
            .map(
                |(run_id, owner, visibility, finished_at, nothing_left, label)| {
                    let map = if visibility == "public" {
                        AtlasMap::Public
                    } else {
                        AtlasMap::Team(owner)
                    };
                    ServedRun {
                        map,
                        run_id,
                        finished_at,
                        nothing_left,
                        label: if map == AtlasMap::Public { None } else { label },
                    }
                },
            )
            .collect())
    }

    /// The latest finished run of `map` as the viewer may read it, or `None`
    /// when the map has none the viewer's session can read (a non-member of
    /// a team gets `None`, exactly as for a group that has no map).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn served_run(
        conn: &mut PgConnection,
        viewer: &Viewer,
        map: AtlasMap,
    ) -> Result<Option<ServedRun>, DbError> {
        let (owner, visibility) = map.tenancy();
        let sql = viewer.splice(
            "WITH run AS ( \
                 SELECT r.id, r.owner_group_id, r.visibility, r.finished_at, \
                        r.map_left_epoch, r.public_left_epoch \
                   FROM atlas_map_runs r \
                  WHERE r.owner_group_id = $1 AND r.visibility = $2 \
                    AND r.finished_at IS NOT NULL \
                    /* {VISIBILITY:r} */ \
                  ORDER BY r.finished_at DESC, r.id DESC \
                  LIMIT 1 \
             ) \
             SELECT run.id, run.owner_group_id, run.visibility::text, run.finished_at, \
                    ( run.map_left_epoch = COALESCE(e.left_n, 0) \
                      AND COALESCE(run.public_left_epoch = p.left_n, false) ) AS nothing_left, \
                    g.display_name \
               FROM run \
               LEFT JOIN readable_set_epochs e \
                 ON e.owner_group_id = $1 /* {VISIBILITY:e} */ \
               LEFT JOIN readable_set_epochs p \
                 ON p.owner_group_id = $3 AND p.visibility = 'public' /* {VISIBILITY:p} */ \
               LEFT JOIN groups g \
                 ON g.id = run.owner_group_id AND run.visibility = 'group'",
            4,
        );
        let mut q = sqlx::query_as::<_, RunRow>(&sql)
            .bind(owner)
            .bind(visibility)
            .bind(WORLD_GROUP);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?.map(
            |(run_id, _, _, finished_at, nothing_left, label)| ServedRun {
                map,
                run_id,
                finished_at,
                nothing_left,
                label: if map == AtlasMap::Public { None } else { label },
            },
        ))
    }

    /// Every theme root (level-0 document, schema v1) of `run_id` in `map`
    /// that the viewer may read, ordered by theme then hierarchy. One
    /// statement on `atlas_map_levels_theme_roots_idx`; it reads each root
    /// document's name, switch and child counts.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails (a stored count that is
    /// not an integer included).
    pub async fn theme_roots(
        conn: &mut PgConnection,
        viewer: &Viewer,
        map: AtlasMap,
        run_id: Uuid,
    ) -> Result<Vec<ThemeRoot>, DbError> {
        let (owner, visibility) = map.tenancy();
        let sql = viewer.splice(
            "SELECT l.theme_id, l.hierarchy, l.group_id, \
                    l.payload->>'name', \
                    CASE WHEN l.payload->'switch'->>'level_id' \
                              ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
                         THEN (l.payload->'switch'->>'level_id')::uuid END, \
                    CASE WHEN l.payload->>'kind' = 'group' \
                         THEN (SELECT COALESCE(SUM((c.value->>'claim_count')::int8), 0)::int8 \
                                 FROM jsonb_array_elements(l.payload->'children') c) \
                         ELSE (SELECT COUNT(*)::int8 \
                                 FROM jsonb_array_elements(l.payload->'nodes') n \
                                WHERE n.value->>'kind' = 'claim') END \
               FROM atlas_map_levels l \
              WHERE l.run_id = $1 AND l.level = 0 \
                AND l.owner_group_id = $2 AND l.visibility = $3 \
                AND l.schema_version = $4 \
                /* {VISIBILITY:l} */ \
              ORDER BY l.theme_id, l.hierarchy",
            5,
        );
        let mut q =
            sqlx::query_as::<_, (Uuid, String, Uuid, Option<String>, Option<Uuid>, i64)>(&sql)
                .bind(run_id)
                .bind(owner)
                .bind(visibility)
                .bind(LEVEL_SCHEMA_VERSION);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn)
            .await?
            .into_iter()
            .filter_map(
                |(theme_id, h, group_id, name, switch_level_id, claim_count)| {
                    Some(ThemeRoot {
                        theme_id,
                        hierarchy: parse_hierarchy(&h)?,
                        group_id,
                        name,
                        switch_level_id,
                        claim_count,
                    })
                },
            )
            .collect())
    }

    /// The claims `run_id` of `map` draws under `theme_id` that the viewer's
    /// session can read, each once, in no particular order: the claim nodes of
    /// the theme's leaves in either hierarchy. Empty when the run draws no
    /// such theme and when the viewer reads none of its claims, so the two
    /// cannot be told apart.
    ///
    /// The run decides the set, not `claims.theme_id`: a claim the viewer can
    /// read in the same theme but that this map does not draw (a private claim
    /// beside the public map, say) is not in it, and a claim moved to another
    /// theme since the build still is, as the map still draws it there.
    /// Superseded claims are included; a caller that wants current ones says
    /// so in the read it scopes with this.
    ///
    /// The theme is a bound parameter, so only its own levels are detoasted
    /// (see [`Self::leaves_of_claim`]).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn theme_claims(
        conn: &mut PgConnection,
        viewer: &Viewer,
        map: AtlasMap,
        run_id: Uuid,
        theme_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let (owner, visibility) = map.tenancy();
        let sql = viewer.splice(
            "SELECT c.id \
               FROM claims c \
              WHERE c.id IN ( \
                    SELECT CASE WHEN n.value->>'id' \
                                     ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
                                THEN (n.value->>'id')::uuid END \
                      FROM atlas_map_levels l \
                     CROSS JOIN LATERAL jsonb_array_elements( \
                           CASE WHEN jsonb_typeof(l.payload->'nodes') = 'array' \
                                THEN l.payload->'nodes' ELSE '[]'::jsonb END) n \
                     WHERE l.run_id = $1 AND l.theme_id = $2 \
                       AND l.owner_group_id = $3 AND l.visibility = $4 \
                       AND l.schema_version = $5 \
                       AND l.payload->>'kind' = 'leaf' \
                       AND n.value->>'kind' = 'claim' \
                       /* {VISIBILITY:l} */) \
                /* {VISIBILITY:c} */",
            6,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(run_id)
            .bind(theme_id)
            .bind(owner)
            .bind(visibility)
            .bind(LEVEL_SCHEMA_VERSION);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The leaf group(s) of `hierarchy` in `run_id` of `map` whose claim nodes
    /// hold `claim_id`, when the viewer's session can read the claim: the
    /// claim's current theme narrows the search to that theme's leaves of the
    /// run, then a containment test runs on those leaves only. Empty when the
    /// claim is unreadable, has no theme, or is on no leaf of that theme; a
    /// claim re-themed since the build is found again after the next one.
    /// More than one group means a malformed run; the caller refuses it.
    ///
    /// Two statements on the viewer's connection, deliberately. With the
    /// theme read in the same statement, `l.theme_id = c.theme_id` is a JOIN
    /// filter: the planner scanned every level of the run and ran the jsonb
    /// tests (detoasting each document) before the theme could narrow
    /// anything. On a run of 13,860 levels that was 976 ms for one lookup
    /// (EXPLAIN ANALYZE, 89k buffers; Atlas W12's latency gate, full
    /// scale). Bound as a parameter, the theme is a cheap scan filter, which
    /// Postgres orders before the jsonb tests, so only the theme's own
    /// levels are detoasted.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a statement fails.
    pub async fn leaves_of_claim(
        conn: &mut PgConnection,
        viewer: &Viewer,
        map: AtlasMap,
        run_id: Uuid,
        hierarchy: AtlasHierarchy,
        claim_id: Uuid,
    ) -> Result<Vec<(Uuid, Uuid)>, DbError> {
        let sql = viewer.splice(
            "SELECT c.theme_id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Option<Uuid>>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let Some(Some(theme_id)) = q.fetch_optional(&mut *conn).await? else {
            return Ok(Vec::new());
        };

        let (owner, visibility) = map.tenancy();
        let sql = viewer.splice(
            "SELECT l.theme_id, l.group_id \
               FROM atlas_map_levels l \
              WHERE l.run_id = $1 AND l.hierarchy = $2 AND l.theme_id = $3 \
                AND l.owner_group_id = $4 AND l.visibility = $5 \
                AND l.schema_version = $6 \
                AND l.payload->>'kind' = 'leaf' \
                AND l.payload->'nodes' @> \
                    jsonb_build_array(jsonb_build_object('kind', 'claim', 'id', $7::text)) \
                /* {VISIBILITY:l} */ \
              ORDER BY l.group_id \
              LIMIT 2",
            8,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid)>(&sql)
            .bind(run_id)
            .bind(hierarchy.as_str())
            .bind(theme_id)
            .bind(owner)
            .bind(visibility)
            .bind(LEVEL_SCHEMA_VERSION)
            .bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// Which of a leaf's node ids the viewer's own session can read, by kind:
    /// claims and evidence through their row security and the viewer's
    /// predicate, agents by existence (an `agents` row is readable by every
    /// session, migration 077). An id is only ever checked against the table
    /// of the kind the document gave it. One statement.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn readable_leaf_nodes(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claims: &[Uuid],
        evidence: &[Uuid],
        agents: &[Uuid],
    ) -> Result<BTreeSet<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT c.id FROM claims c WHERE c.id = ANY($1) /* {VISIBILITY:c} */ \
             UNION ALL \
             SELECT e.id FROM evidence e WHERE e.id = ANY($2) /* {VISIBILITY:e} */ \
             UNION ALL \
             SELECT a.id FROM agents a WHERE a.id = ANY($3)",
            4,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(claims)
            .bind(evidence)
            .bind(agents);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?.into_iter().collect())
    }

    /// The co-owned edges of team `team`'s map that the viewer's own session
    /// reads between two of `nodes` (a served leaf's nodes, each with the
    /// kind the document gives it), with their weighing inputs. See the
    /// module documentation ("The co-owned overlay") for the narrow subset of
    /// co-owned edges this can reach.
    ///
    /// An edge row is returned when:
    /// * it is co-owned (`visibility = 'group'`, `co_owner_group_id` set) and
    ///   `team` is its owner or its co-owner, so it belongs on this team's
    ///   map. An edge of two other teams is not, even for a viewer in all
    ///   three;
    /// * it is in force (`valid_to` unset or in the future, as on every edge
    ///   read);
    /// * each end matches a claim or evidence node of `nodes` by id AND kind
    ///   (`source_type`/`target_type`), so an id is never matched against a
    ///   row of another kind. Agent nodes are not looked up: an agent edge
    ///   carries no flow, the trigger never co-owns one (an agent meets as
    ///   public), and a high-volume agent's edge list is the costly part of
    ///   such a join;
    /// * the viewer's session reads it: the edge splice, with row security
    ///   beneath on the caller's stamped connection, admits a co-owned row
    ///   only to a session in both of its groups.
    ///
    /// The mass rows are read only when an evidence-to-claim row is
    /// returned: live (`retracted_at` unset) rows keyed by that evidence and
    /// claim, with the frame's size and the claim's hypothesis index, each of
    /// the three tables filtered by the MAP's audience as
    /// `AtlasFlowRepository::read_flow_inputs` filters them (public, or
    /// `team`'s) and by the viewer's session. So an overlay edge is weighed
    /// as the nightly weighs a leaf edge of that map, and one edge weighs the
    /// same for every viewer who gets it. No claim or belief column is read.
    ///
    /// Bounded and best-effort: both statements run in a nested transaction
    /// (a savepoint inside the caller's transaction, a transaction on a
    /// session-stamped connection) under a local `statement_timeout` of
    /// `timeout`, and that nested transaction is always rolled back (it only
    /// reads), which also ends the timeout. An error, a timeout included,
    /// therefore leaves `conn` usable for the caller's remaining work.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a statement fails or times out, with `conn`
    /// rolled back to where it was.
    pub async fn co_owned_leaf_edges(
        conn: &mut PgConnection,
        viewer: &Viewer,
        team: Uuid,
        nodes: &[LeafNode],
        timeout: Duration,
    ) -> Result<CoOwnedLeafEdges, DbError> {
        let nodes: Vec<LeafNode> = nodes
            .iter()
            .copied()
            .filter(|n| n.kind != LeafNodeKind::Agent)
            .collect();
        if nodes.len() < 2 {
            return Ok(CoOwnedLeafEdges::empty());
        }
        let mut sp = sqlx::Acquire::begin(&mut *conn).await?;
        let read = Self::read_co_owned_leaf_edges(&mut sp, viewer, team, &nodes, timeout).await;
        // Read-only: never kept. The rollback also ends the local timeout.
        let rolled_back = sp.rollback().await;
        let out = read?;
        rolled_back?;
        Ok(out)
    }

    /// The statements of [`Self::co_owned_leaf_edges`], on its nested
    /// transaction: the local `statement_timeout` (a `SET LOCAL`, ended by
    /// that transaction's rollback), then the edge read and the mass read.
    /// `nodes` holds no agent and at least two nodes.
    async fn read_co_owned_leaf_edges(
        conn: &mut PgConnection,
        viewer: &Viewer,
        team: Uuid,
        nodes: &[LeafNode],
        timeout: Duration,
    ) -> Result<CoOwnedLeafEdges, DbError> {
        let ms = timeout.as_millis().max(1);
        sqlx::query("SELECT set_config('statement_timeout', $1, true)")
            .bind(format!("{ms}ms"))
            .execute(&mut *conn)
            .await?;
        let ids: Vec<Uuid> = nodes.iter().map(|n| n.id).collect();
        let kinds: Vec<&str> = nodes.iter().map(|n| n.kind.as_str()).collect();
        let sql = viewer.splice(
            "SELECT e.id, e.source_type::text, e.source_id, e.target_type::text, e.target_id, \
                    e.relationship::text, e.properties -> 'strength' \
               FROM edges e \
               JOIN unnest($1::uuid[], $2::text[]) AS s(id, kind) \
                 ON s.id = e.source_id AND s.kind = e.source_type::text \
               JOIN unnest($1::uuid[], $2::text[]) AS t(id, kind) \
                 ON t.id = e.target_id AND t.kind = e.target_type::text \
              WHERE e.visibility = 'group' \
                AND e.co_owner_group_id IS NOT NULL \
                AND (e.owner_group_id = $3 OR e.co_owner_group_id = $3) \
                AND (e.valid_to IS NULL OR e.valid_to > now()) \
                /* {EDGE_VISIBILITY:e} */ \
              ORDER BY e.id",
            4,
        );
        let mut q = sqlx::query_as::<_, OverlayRow>(&sql)
            .bind(&ids)
            .bind(&kinds)
            .bind(team);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&mut *conn).await?;

        let mut out = CoOwnedLeafEdges::empty();
        let mut joined: BTreeSet<LeafNode> = BTreeSet::new();
        let mut pairs: BTreeSet<(Uuid, Uuid)> = BTreeSet::new();
        for (id, st, sid, tt, tid, relationship, strength) in rows {
            let (Some(sk), Some(tk)) = (
                LeafNodeKind::from_stored(&st),
                LeafNodeKind::from_stored(&tt),
            ) else {
                continue;
            };
            let source = LeafNode { kind: sk, id: sid };
            let target = LeafNode { kind: tk, id: tid };
            match (sk, tk) {
                (LeafNodeKind::Claim, LeafNodeKind::Claim) => {
                    out.inputs.link_strengths.insert(id, strength);
                }
                (LeafNodeKind::Evidence, LeafNodeKind::Claim) => {
                    pairs.insert((sid, tid));
                }
                _ => {}
            }
            joined.insert(source);
            joined.insert(target);
            out.set.edges.push(LeafEdge {
                source,
                target,
                relationship,
                origin: LeafEdgeOrigin::Stored { edge_ids: vec![id] },
            });
        }
        out.set.edges.sort_by(|a, b| {
            (a.source, a.target, &a.relationship).cmp(&(b.source, b.target, &b.relationship))
        });
        out.set.nodes = joined.into_iter().collect();
        let of = |k: LeafNodeKind| out.set.nodes.iter().filter(|n| n.kind == k).count();
        out.set.counts = LeafCounts {
            claims: of(LeafNodeKind::Claim),
            agents: of(LeafNodeKind::Agent),
            evidence: of(LeafNodeKind::Evidence),
            nodes: out.set.nodes.len(),
            edges: out.set.edges.len(),
            ..LeafCounts::default()
        };

        if !pairs.is_empty() {
            let evidence: Vec<Uuid> = pairs.iter().map(|p| p.0).collect();
            let claims: Vec<Uuid> = pairs.iter().map(|p| p.1).collect();
            let sql = viewer.splice(
                "SELECT mf.id, mf.evidence_id, mf.claim_id, mf.frame_id, \
                        array_length(f.hypotheses, 1), cf.hypothesis_index, mf.masses \
                   FROM mass_functions mf \
                   JOIN unnest($1::uuid[], $2::uuid[]) AS p(ev, claim) \
                     ON p.ev = mf.evidence_id AND p.claim = mf.claim_id \
                   JOIN frames f ON f.id = mf.frame_id \
                    AND (f.visibility = 'public' \
                         OR (f.visibility = 'group' AND f.owner_group_id = $3)) \
                    /* {VISIBILITY:f} */ \
                   LEFT JOIN claim_frames cf \
                     ON cf.claim_id = mf.claim_id AND cf.frame_id = mf.frame_id \
                    AND (cf.visibility = 'public' \
                         OR (cf.visibility = 'group' AND cf.owner_group_id = $3)) \
                    /* {VISIBILITY:cf} */ \
                  WHERE mf.retracted_at IS NULL \
                    AND (mf.visibility = 'public' \
                         OR (mf.visibility = 'group' AND mf.owner_group_id = $3)) \
                    /* {VISIBILITY:mf} */ \
                  ORDER BY mf.id",
                4,
            );
            let mut q = sqlx::query_as::<_, OverlayMassRow>(&sql)
                .bind(&evidence)
                .bind(&claims)
                .bind(team);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            for (id, ev, claim, frame, count, index, masses) in q.fetch_all(&mut *conn).await? {
                out.inputs.evidence_masses.push(EvidenceMassRow {
                    id,
                    evidence: ev,
                    claim,
                    frame,
                    // As in `AtlasFlowRepository::read_flow_inputs`: 0 reads
                    // as "no usable frame" downstream.
                    hypothesis_count: count.unwrap_or(0),
                    hypothesis_index: index,
                    masses,
                });
            }
        }
        Ok(out)
    }
}
