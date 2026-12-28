//! Claim theme persistence for hierarchical retrieval.
//! Themes are topic clusters; each claim belongs to at most one theme.

use crate::errors::DbError;
use crate::repos::cluster_neighborhood::neighborhood_member_sql;
use crate::repos::privatization::{
    PrivatizationRepository, SEAL_THEMES_TOUCHED_EVENT, SEAL_TOUCHED_THEME_IDS_KEY,
};
use crate::repos::vector_scan::{
    begin_exact_vector_scan, begin_iterative_hnsw, exact_retry_or_first_pass,
};
use chrono::{DateTime, Utc};
use sqlx::{Connection, PgPool, Row};
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClaimThemeRow {
    pub id: Uuid,
    pub label: String,
    pub description: String,
    pub claim_count: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One theme of [`ClaimThemeRepository::preview_unthemed_assignment`]: how
/// many unthemed claims the assignment would place on it. `theme_id` (and so
/// `label`) is `None` for claims no theme can take (no theme has a centroid).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UnthemedAssignmentPreviewRow {
    pub theme_id: Option<Uuid>,
    pub label: Option<String>,
    pub claims: i64,
}

/// Read-path projection of a theme: everything a caller needs to decide
/// whether to open it, without writing anything.
///
/// Deliberately a SEPARATE struct from [`ClaimThemeRow`] rather than extra
/// fields on it. `sqlx::FromRow` resolves columns by name at RUNTIME, so
/// adding `member_count` / `centroid_dim` to `ClaimThemeRow` would make every
/// existing `query_as::<_, ClaimThemeRow>` whose SELECT omits them fail when
/// executed, not when compiled — the same hazard documented on `ClaimRow` in
/// `claim.rs` (which every `ClaimRow` statement avoids by projecting the one
/// `claim_row_columns!` list).
///
/// ## Why there is no stored count
///
/// `claim_themes.claim_count` is denormalised and **not maintained** by the
/// assignment writers: `assign_claim`, `bulk_assign` and `unassign_claim` all
/// write `claims.theme_id` and never touch it; only
/// [`ClaimThemeRepository::update_count`] does. It is also a corpus-wide
/// figure: it counts members the caller may not read, so serving it is a
/// cardinality oracle over other teams' private claims. This row used to carry
/// it as `stored_claim_count`; backlog 06f5c5b2 removed it, following the
/// themes overview route. `member_count` is the live, viewer-filtered
/// `COUNT(*) FROM claims WHERE theme_id = t.id AND is_current`.
///
/// A row exists only for a theme with at least one current member the viewer
/// can read, so `member_count` is always at least 1.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ThemeSummaryRow {
    pub id: Uuid,
    pub label: String,
    pub description: String,
    /// Live count of the `is_current` claims assigned to this theme that the
    /// viewer can read.
    pub member_count: i64,
    /// Derived from which centroid column is populated: `3072`, `1536`, or
    /// `None` when the theme has no centroid at all (created but never
    /// fitted). `claim_themes` has no `centroid_dim` column.
    pub centroid_dim: Option<i32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One member of a theme, as returned by
/// [`ClaimThemeRepository::member_claim_ids`]. Carries no `content` — see
/// that method's docstring for why.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ThemeMemberRow {
    pub claim_id: Uuid,
    pub truth_value: f64,
    pub created_at: DateTime<Utc>,
}

/// Most themes one [`ClaimThemeRepository::overview_page`] call returns. The
/// HTTP handler clamps `limit` to it, and the repo clamps again so a direct
/// caller cannot exceed it.
pub const THEME_OVERVIEW_PAGE_MAX: i64 = 200;

/// One theme of [`ClaimThemeRepository::overview_page`]: a theme the viewer can
/// read at least one current member of, with that count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeOverviewRow {
    pub id: Uuid,
    /// Stored label. NOT viewer-derived. The theme scripts that name themes
    /// and clusters sample public, non-intake members only
    /// (`scripts/theme_lib.py::public_label_source` lists every such path),
    /// but a label stored before that rule, until an operator relabels, may
    /// summarise text the viewer cannot read (the label residual on
    /// `D-PR16-theme-cluster-viewer-scope`). Cut to 200 characters.
    pub label: String,
    /// Current claims assigned to this theme that the viewer can read. `>= 1`.
    pub member_count: i64,
}

/// One page of [`ClaimThemeRepository::overview_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeOverviewPage {
    pub themes: Vec<ThemeOverviewRow>,
    /// Themes with at least one member this viewer can read (all pages).
    pub total: i64,
    /// Position after the last row, when more rows follow.
    pub next: Option<ThemeOverviewCursor>,
}

/// Keyset position in the overview's `member_count DESC, id ASC` order.
///
/// Callers see it only as the opaque token from [`Self::encode`], which
/// `GET /api/v1/graph/themes/overview` hands out as `next_cursor` and accepts
/// back as `after`. A forged token only moves the starting point of a read
/// that stays viewer-filtered: the keyset predicate is a pure position, so a
/// count or id that matches no row is not an existence signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeOverviewCursor {
    pub member_count: i64,
    pub id: Uuid,
}

/// Version prefix of [`ThemeOverviewCursor`]'s token, so a later format (or a
/// `LabelCursor`'s `k1.`) is refused rather than half-parsed.
const THEME_OVERVIEW_CURSOR_PREFIX: &str = "t1.";

impl ThemeOverviewCursor {
    /// The cursor of `row`, the last row of a page.
    #[must_use]
    pub const fn of(row: &ThemeOverviewRow) -> Self {
        Self {
            member_count: row.member_count,
            id: row.id,
        }
    }

    /// The opaque token: `t1.<member_count>.<id hex>`. URL-safe.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{THEME_OVERVIEW_CURSOR_PREFIX}{}.{}",
            self.member_count,
            self.id.simple()
        )
    }

    /// Parse a token from [`Self::encode`]. `None` for anything else,
    /// including a count below 1: no listed theme has fewer than one readable
    /// member, so such a token was not handed out.
    #[must_use]
    pub fn decode(token: &str) -> Option<Self> {
        let rest = token.strip_prefix(THEME_OVERVIEW_CURSOR_PREFIX)?;
        let (count, id) = rest.split_once('.')?;
        // `i64::from_str` accepts a leading `+`; the encoder never writes one.
        if !count.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let member_count: i64 = count.parse().ok()?;
        if member_count < 1 {
            return None;
        }
        let id = Uuid::try_parse(id).ok()?;
        Some(Self { member_count, id })
    }
}

/// Raw row of the overview statement. Private, and a separate struct rather
/// than fields bolted onto [`ThemeSummaryRow`]: `FromRow` resolves columns by
/// name at run time (the hazard documented on [`ThemeSummaryRow`]). `id`,
/// `label` and `member_count` are `NULL` on the empty-page sentinel row.
#[derive(sqlx::FromRow)]
struct ThemeOverviewSqlRow {
    total_themes: i64,
    id: Option<Uuid>,
    label: Option<String>,
    member_count: Option<i64>,
}

/// Treat a blank/whitespace-only `label_prefix` as "no filter".
///
/// `starts_with(label, '')` is true for every row, so an empty prefix is
/// already a no-op — normalising it to `NULL` just keeps the planner on the
/// unfiltered path and makes the intent explicit at the call site.
fn normalize_prefix(label_prefix: Option<&str>) -> Option<String> {
    label_prefix
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(ToString::to_string)
}

/// A claim flagged as potentially misplaced by cluster-level metrics.
#[derive(Debug, Clone)]
pub struct BoundaryClaimRow {
    pub claim_id: Uuid,
    pub theme_id: Option<Uuid>,
    pub boundary_ratio: f64,
    pub centroid_distance: f64,
    pub content_preview: String,
}

/// A theme that may need splitting due to high intra-cluster variance.
#[derive(Debug, Clone)]
pub struct SplitCandidateRow {
    pub theme_id: Uuid,
    pub label: String,
    /// Live count of the theme's current members the viewer can read, never
    /// the stored `claim_themes.claim_count` (backlog 06f5c5b2).
    pub claim_count: i64,
    pub avg_distance: f64,
    pub max_distance: f64,
}

/// A theme with distant assigned claims, suggesting a new theme may be needed.
#[derive(Debug, Clone)]
pub struct DistantClaimsRow {
    pub source_theme: String,
    pub distant_claims: i64,
    pub avg_distance: f64,
}

/// Result of a centroid recomputation for a single theme.
#[derive(Debug, Clone)]
pub struct RecomputedThemeRow {
    pub id: Uuid,
    pub label: String,
    pub claim_count: i32,
}

/// The themes with no centroid (`claim_themes.centroid` NULL, so no claim can
/// be assigned to them), sorted by what
/// [`ClaimThemeRepository::settle_seal_emptied_themes`] does with each. Ids
/// only, each list in id order: a theme's label may still summarise the text
/// of the claim whose seal emptied it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SealEmptiedThemes {
    /// Emptied by a seal, and holding an embedded member again: re-seeded
    /// from its members.
    pub reseed: Vec<Uuid>,
    /// Emptied by a seal, and still without a member embedded at either
    /// width, nor a `centroid_3072`: retired.
    pub retire: Vec<Uuid>,
    /// Emptied by a seal, but still used at 3072 dimensions (a
    /// `centroid_3072`, or a member with an `embedding_3072`): left alone,
    /// only reported.
    pub kept_3072: Vec<Uuid>,
    /// Without a centroid, but named by no seal's record (a theme an operator
    /// just created, for example): left alone, only reported.
    pub unrecorded: Vec<Uuid>,
}

/// What one [`ClaimThemeRepository::settle_seal_emptied_themes`] did. Ids
/// only, each list in id order.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SettledThemes {
    /// The themes re-seeded from their embedded members.
    pub reseeded: Vec<Uuid>,
    /// The themes whose rows were deleted.
    pub retired: Vec<Uuid>,
    /// The claims that were members of a theme to retire and are now in none.
    pub unthemed_claims: Vec<Uuid>,
    /// Every theme to retire, when there were more than the caller's limit:
    /// none of them was retired and none of their members unthemed.
    pub over_limit: Vec<Uuid>,
    /// As [`SealEmptiedThemes::kept_3072`].
    pub kept_3072: Vec<Uuid>,
    /// As [`SealEmptiedThemes::unrecorded`].
    pub unrecorded: Vec<Uuid>,
}

/// Validate `centroid_dim` and return the `(theme_centroid_col,
/// claim_embedding_col)` pair for the SQL builders below.
///
/// Returns `None` for unsupported dims. This is the *only* path by which a
/// pgvector column name reaches the dim-aware `format!`-interpolated SQL in
/// this module — keeping the mapping here means the layering test in
/// `epigraph-engine` does not need to know column names exist, while the
/// SQL stays injection-safe.
#[must_use]
pub fn centroid_columns_for_dim(centroid_dim: u32) -> Option<(&'static str, &'static str)> {
    match centroid_dim {
        1536 => Some(("centroid", "embedding")),
        3072 => Some(("centroid_3072", "embedding_3072")),
        _ => None,
    }
}

/// Theme membership of a query's nearest neighbourhood, measured by
/// [`ClaimThemeRepository::nearest_theme_coverage_since`].
///
/// The input to the diverse-retrieval coverage guard: diverse mode draws its
/// candidates ONLY from members of the themes it shortlisted, so if most of the
/// claims nearest a query are outside that shortlist (unthemed, or in a theme
/// that was not shortlisted), diverse mode cannot see them and should not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighbourhoodThemeCoverage {
    /// Rows the probe actually returned. At most the requested `k`, and fewer
    /// when the viewer can see fewer candidates, or when an approximate (HNSW)
    /// index scan returns a truncated candidate list — so a coverage fraction
    /// must be computed over THIS, never over the requested `k`.
    pub probed: i64,
    /// How many of the probed rows diverse mode could actually return: members
    /// of one of the shortlisted themes that also carry an embedding at the
    /// dimension diverse mode ranks by. A claim that is unthemed, in a theme
    /// outside the shortlist, or missing that embedding is unreachable and
    /// does not count.
    pub reachable: i64,
}

pub struct ClaimThemeRepository;

impl ClaimThemeRepository {
    /// Create a new theme (centroid stored separately via raw SQL for vector type)
    ///
    /// Executor-generic, like the other writes the HTTP `create-with-centroid`
    /// route makes, so a caller can put the theme row, its
    /// centroid and its claim assignment in ONE transaction. Written separately
    /// on a pool, a refused assignment left the theme row behind (batch H-a
    /// review: `claim_themes +1` with the call reported as failed).
    pub async fn create<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        label: &str,
        description: &str,
    ) -> Result<ClaimThemeRow, DbError> {
        let row = sqlx::query_as::<_, ClaimThemeRow>(
            "INSERT INTO claim_themes (label, description) VALUES ($1, $2) \
             RETURNING id, label, description, claim_count, created_at, updated_at",
        )
        .bind(label)
        .bind(description)
        .fetch_one(executor)
        .await
        .map_err(DbError::from)?;
        Ok(row)
    }

    /// Store the centroid vector for a theme.
    /// `centroid_pgvec` is a pgvector string literal, e.g. "[0.1,0.2,...]"
    pub async fn set_centroid<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        theme_id: Uuid,
        centroid_pgvec: &str,
    ) -> Result<(), DbError> {
        sqlx::query(
            "UPDATE claim_themes SET centroid = $2::vector, updated_at = NOW() WHERE id = $1",
        )
        .bind(theme_id)
        .bind(centroid_pgvec)
        .execute(executor)
        .await
        .map_err(DbError::from)?;
        Ok(())
    }

    /// Set a theme's centroid to the mean of the given claims' 1536-d
    /// embeddings, computed in the database.
    ///
    /// # Why this exists
    ///
    /// `scripts/maintain_themes.py` used to compute sub-theme centroids
    /// client-side from the raw vectors `GET /themes/:id/embeddings` handed
    /// back. PR-07 stops that endpoint disclosing raw vectors (plan §4.9 row
    /// 4), so the averaging moves here — the server already holds the vectors,
    /// and this is the only remaining reason a caller needed them.
    ///
    /// The read is viewer-filtered: a centroid is an aggregate *of claim
    /// content*, so averaging rows the caller cannot see would leak their
    /// position in embedding space. `Bypass` viewers average everything, which
    /// is what a maintenance job wants.
    ///
    /// Returns the number of claims that contributed. Zero means no visible
    /// claim in `claim_ids` had an embedding, and the centroid is left unset
    /// rather than written as NULL.
    pub async fn set_centroid_from_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        theme_id: Uuid,
        claim_ids: &[Uuid],
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            "UPDATE claim_themes t \
             SET centroid = agg.centroid, updated_at = NOW() \
             FROM ( \
                 SELECT AVG(c.embedding)::vector AS centroid, COUNT(*) AS n \
                 FROM claims c \
                 WHERE c.id = ANY($2) AND c.embedding IS NOT NULL \
                   /* {VISIBILITY:c} */ \
             ) agg \
             WHERE t.id = $1 AND agg.n > 0 \
             RETURNING agg.n",
            3,
        );
        let mut q = sqlx::query_scalar::<_, i64>(&sql)
            .bind(theme_id)
            .bind(claim_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let n = q.fetch_optional(executor).await.map_err(DbError::from)?;
        Ok(n.unwrap_or(0))
    }

    /// Assign a single claim to a theme, as `viewer`.
    ///
    /// Takes a CONNECTION, never the pool: run it on a transaction stamped
    /// with the viewer, so the rules the database keys on the writer apply
    /// (migration 166's role-holder rule reads the stamped principal; backlog
    /// d7368e01). The statement also splices `{WRITABLE:c}`, so `false` means
    /// no row matched: no such claim, or one whose owner group the viewer does
    /// not write.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails, and
    /// `DbError::RoleHolderRequired` when the role-holder rule refuses.
    pub async fn assign_claim(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
        theme_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice_write(
            "UPDATE claims AS c SET theme_id = $2, updated_at = NOW() \
              WHERE c.id = $1 /* {WRITABLE:c} */",
            3,
        );
        let mut q = sqlx::query(&sql).bind(claim_id).bind(theme_id);
        // Conditional: a `Bypass` viewer renders `" "` and has no `$3`.
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.execute(&mut *conn).await?.rows_affected() > 0)
    }

    /// Bulk assign a slice of claims to a theme
    ///
    /// An `UPDATE claims`, so `claims_tenancy`'s `WITH CHECK` governs it: on an
    /// unstamped session it is refused (`42501`) for any row it can see. Locks the
    /// claims in id order.
    pub async fn bulk_assign<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        claim_ids: &[Uuid],
        theme_id: Uuid,
    ) -> Result<u64, DbError> {
        let result = sqlx::query(
            "UPDATE claims SET theme_id = $2, updated_at = NOW() WHERE id IN \
             (SELECT id FROM claims WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE)",
        )
        .bind(claim_ids)
        .bind(theme_id)
        .execute(executor)
        .await
        .map_err(DbError::from)?;
        Ok(result.rows_affected())
    }

    /// Update the denormalized claim count for a theme
    pub async fn update_count<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        theme_id: Uuid,
        count: i32,
    ) -> Result<(), DbError> {
        sqlx::query("UPDATE claim_themes SET claim_count = $2, updated_at = NOW() WHERE id = $1")
            .bind(theme_id)
            .bind(count)
            .execute(executor)
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    /// List all themes ordered by claim_count DESC
    pub async fn list(pool: &PgPool) -> Result<Vec<ClaimThemeRow>, DbError> {
        let rows = sqlx::query_as::<_, ClaimThemeRow>(
            "SELECT id, label, description, claim_count, created_at, updated_at \
             FROM claim_themes ORDER BY claim_count DESC",
        )
        .fetch_all(pool)
        .await
        .map_err(DbError::from)?;
        Ok(rows)
    }

    /// Paged theme summaries for the READ path, largest first by live member
    /// count. `label_prefix` filters on `starts_with(label, prefix)`; `None`
    /// (or an empty string) means no filter.
    ///
    /// See [`ThemeSummaryRow`] for why this does not reuse [`Self::list`]:
    /// `list` reports the denormalised `claim_count`, which the assignment
    /// writers do not maintain.
    ///
    /// Ordering is `member_count DESC, label ASC, id ASC`. The `id` tiebreaker
    /// is load-bearing, not cosmetic: `label` carries no UNIQUE constraint, so
    /// without it two same-label themes could swap places between two pages of
    /// the same walk and a caller would see one twice and the other never.
    ///
    /// Viewer-scoped in WHICH themes appear, not only in their counts
    /// (backlog 06f5c5b2, following [`Self::overview_page`]): a theme is
    /// listed only when the viewer can read at least one of its
    /// current members. A zero row would publish the id and label of a theme
    /// made only of another team's private claims. `claim_themes` is not a
    /// tenancy table (migration 062's `tier_a` does not list it); the narrowing
    /// comes from the viewer-filtered member counts. The LABEL itself is not
    /// narrowed; see the label residual on [`Self::overview_page`].
    /// [`Self::count_summaries`] applies the same predicate, so the two describe
    /// one population.
    pub async fn list_summaries<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        label_prefix: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ThemeSummaryRow>, DbError> {
        let prefix = normalize_prefix(label_prefix);
        // `c.is_current`, not `COALESCE(c.is_current, true)`: the column is
        // `NOT NULL DEFAULT true`, and only the bare form lets the planner use
        // migration 196's partial index (see `overview_page`).
        let sql = viewer.splice(
            "WITH counts AS ( \
                 SELECT c.theme_id, COUNT(*)::int8 AS member_count \
                 FROM claims c \
                 WHERE c.theme_id IS NOT NULL \
                   AND c.is_current \
                   /* {VISIBILITY:c} */ \
                 GROUP BY c.theme_id \
             ) \
             SELECT t.id, t.label, t.description, \
                    k.member_count, \
                    CASE WHEN t.centroid_3072 IS NOT NULL THEN 3072 \
                         WHEN t.centroid IS NOT NULL THEN 1536 \
                         ELSE NULL END::int4 AS centroid_dim, \
                    t.created_at, t.updated_at \
             FROM counts k \
             JOIN claim_themes t ON t.id = k.theme_id \
             WHERE ($1::text IS NULL OR starts_with(t.label, $1::text)) \
             ORDER BY k.member_count DESC, t.label ASC, t.id ASC \
             LIMIT $2 OFFSET $3",
            4,
        );
        let mut q = sqlx::query_as::<_, ThemeSummaryRow>(&sql)
            .bind(prefix.as_deref()) // $1
            .bind(limit) // $2
            .bind(offset); // $3
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g); // $4
        }
        let rows = q.fetch_all(executor).await.map_err(DbError::from)?;
        Ok(rows)
    }

    /// Total themes [`Self::list_summaries`] would page through for this
    /// viewer and `label_prefix`, so a caller can tell a short page from the
    /// end of the list.
    ///
    /// Same predicate as its paging twin: the prefix, and at least one current
    /// member the viewer can read. An unscoped count of `claim_themes` rows
    /// would report the all-private themes the page hides (backlog 06f5c5b2),
    /// and would make `offset + returned < total` promise pages that never
    /// come.
    pub async fn count_summaries<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        label_prefix: Option<&str>,
    ) -> Result<i64, DbError> {
        let prefix = normalize_prefix(label_prefix);
        let sql = viewer.splice(
            "SELECT COUNT(*)::int8 FROM claim_themes t \
             WHERE ($1::text IS NULL OR starts_with(t.label, $1::text)) \
               AND EXISTS ( \
                   SELECT 1 FROM claims c \
                   WHERE c.theme_id = t.id AND c.is_current \
                     /* {VISIBILITY:c} */ \
               )",
            2,
        );
        let mut q = sqlx::query_scalar::<_, i64>(&sql).bind(prefix.as_deref()); // $1
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g); // $2
        }
        let count = q.fetch_one(executor).await.map_err(DbError::from)?;
        Ok(count)
    }

    /// Single theme summary by id, as `viewer` may see it.
    ///
    /// `None` when no such theme exists **or** when the viewer can read none of
    /// its current members, deliberately indistinguishable (backlog 06f5c5b2):
    /// a summary of an all-private theme would publish its id, label and
    /// existence. The caller decides whether `None` is a 404 or a silent skip.
    /// `member_count` is viewer-filtered for the reason given on
    /// [`Self::list_summaries`].
    ///
    /// Generic over [`sqlx::PgExecutor`] so a caller holding a viewer-stamped
    /// connection (`routes/search.rs::semantic_search`'s theme pin, the MCP
    /// theme tools) runs it on that connection.
    ///
    /// `label` is derived from member content with no visibility filter (the
    /// labelling script samples the members nearest the stored centroid), so a
    /// caller that answers a viewer who may not read every member must not
    /// return it; the REST theme pin reads only `member_count`.
    pub async fn get_summary<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        theme_id: Uuid,
    ) -> Result<Option<ThemeSummaryRow>, DbError> {
        let sql = viewer.splice(
            "SELECT t.id, t.label, t.description, \
                    m.member_count, \
                    CASE WHEN t.centroid_3072 IS NOT NULL THEN 3072 \
                         WHEN t.centroid IS NOT NULL THEN 1536 \
                         ELSE NULL END::int4 AS centroid_dim, \
                    t.created_at, t.updated_at \
             FROM claim_themes t \
             CROSS JOIN LATERAL ( \
                 SELECT COUNT(*)::int8 AS member_count FROM claims c \
                 WHERE c.theme_id = t.id AND c.is_current \
                   /* {VISIBILITY:c} */ \
             ) m \
             WHERE t.id = $1 AND m.member_count > 0",
            2,
        );
        let mut q = sqlx::query_as::<_, ThemeSummaryRow>(&sql).bind(theme_id); // $1
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g); // $2
        }
        let row = q.fetch_optional(executor).await.map_err(DbError::from)?;
        Ok(row)
    }

    /// Every theme carrying EXACTLY this label that `viewer` can see, oldest
    /// first.
    ///
    /// Returns a `Vec`, not an `Option`, on purpose: `claim_themes` has no
    /// `UNIQUE(label)` constraint, and the retired k-means tool's additive runs
    /// (`theme_cluster(wipe_first=false)`) left duplicate `auto-00` rows. A
    /// resolver that returned "the first match" would silently pick one of
    /// several distinct themes; callers must see the ambiguity and refuse
    /// rather than guess.
    ///
    /// "Can see" is [`Self::list_summaries`]' rule: at least one current member
    /// the viewer can read (backlog 06f5c5b2). An unscoped lookup put the ids of
    /// all-private themes into the MCP duplicate-label error, and turned a
    /// label miss into an id-bearing "no theme with id" answer.
    pub async fn find_by_label<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        label: &str,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT t.id FROM claim_themes t \
             WHERE t.label = $1 \
               AND EXISTS ( \
                   SELECT 1 FROM claims c \
                   WHERE c.theme_id = t.id AND c.is_current \
                     /* {VISIBILITY:c} */ \
               ) \
             ORDER BY t.created_at ASC, t.id ASC",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(label); // $1
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g); // $2
        }
        let ids = q.fetch_all(executor).await.map_err(DbError::from)?;
        Ok(ids)
    }

    /// One page of a theme's member claims — **ids and metadata only, never
    /// `content`**.
    ///
    /// Withholding content is a deliberate scope decision, not an oversight:
    /// every content-returning read in this system runs the PRIVATE-visibility
    /// redaction pass (`batch_check_content_access` in
    /// `epigraph-mcp/src/tools/claims.rs`), and a membership listing that
    /// returned previews would be a second, unredacted content surface.
    /// Callers resolve ids through `get_claim`, which redacts.
    ///
    /// Restricted to `is_current` members so the count and the page agree with
    /// each other and with what the retrieval path can actually return
    /// (migration 052 forces `embedding IS NULL` on retired rows, so a retired
    /// member is unreachable by semantic recall anyway).
    ///
    /// Ordered `created_at ASC, id ASC` — the `id` tiebreaker makes the walk
    /// stable across pages for claims sharing a timestamp (bulk ingest writes
    /// many rows within the same microsecond).
    /// Viewer-filtered. Withholding `content` (see above) bounds the damage of
    /// an unfiltered read but does not remove it: claim IDs, truth values and
    /// timestamps for rows the caller cannot read are themselves a disclosure,
    /// and every id returned here is directly resolvable via `get_claim`.
    pub async fn member_claim_ids<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        theme_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ThemeMemberRow>, DbError> {
        let sql = viewer.splice(
            "SELECT c.id AS claim_id, c.truth_value, c.created_at \
             FROM claims c \
             WHERE c.theme_id = $1 AND COALESCE(c.is_current, true) \
               /* {VISIBILITY:c} */ \
             ORDER BY c.created_at ASC, c.id ASC \
             LIMIT $2 OFFSET $3",
            4,
        );
        let mut q = sqlx::query_as::<_, ThemeMemberRow>(&sql)
            .bind(theme_id) // $1
            .bind(limit) // $2
            .bind(offset); // $3
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g); // $4
        }
        let rows = q.fetch_all(executor).await.map_err(DbError::from)?;
        Ok(rows)
    }

    /// Find themes whose centroids are most similar to the query vector.
    ///
    /// Returns `(theme_id, label, similarity)` tuples ordered by descending similarity.
    /// Uses the pgvector `<=>` cosine distance operator; similarity = 1 - distance.
    ///
    /// `centroid_dim` selects the pgvector column inside `claim_themes`:
    /// `1536` → `centroid`, `3072` → `centroid_3072`. Any other value returns
    /// `DbError::InvalidData` — the dim gate is the *only* path by which a
    /// column name is interpolated, which is what makes the `format!`-built
    /// SQL injection-safe.
    ///
    /// # Executor, and why this one takes no `Viewer`
    ///
    /// Generic over [`sqlx::PgExecutor`] so a caller holding a viewer-stamped
    /// connection can run this statement on it instead of the raw pool. PR-29
    /// widened it for `routes/search.rs::semantic_search`; `&PgPool` still
    /// satisfies the bound, so the `epigraph-engine` wrapper compiles
    /// unchanged.
    ///
    /// It takes no `&Viewer` because `claim_themes` carries no tenancy to filter
    /// on — see the `EXECUTOR_WITHOUT_VIEWER` entry in
    /// `epigraph-db/tests/visibility_lint.rs`, which records the measurement.
    ///
    /// It ranks EVERY theme row, including themes whose members the caller
    /// cannot read, so no request path that answers a viewer uses it any more
    /// (backlog 408e1f7a): REST `semantic_search` and the engine's diverse
    /// pipeline rank with [`Self::find_similar_visible_themes_at_dim`]. Its
    /// callers are the `claims:admin` theme reassignment route and the engine's
    /// pool wrapper, whose only caller is a test.
    pub async fn find_similar_themes_at_dim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        query_vec: &str,
        limit: i32,
        centroid_dim: u32,
    ) -> Result<Vec<(Uuid, String, f64)>, DbError> {
        let (theme_col, _) =
            centroid_columns_for_dim(centroid_dim).ok_or_else(|| DbError::InvalidData {
                reason: format!("unsupported centroid_dim: {centroid_dim} (must be 1536 or 3072)"),
            })?;

        let sql = format!(
            "SELECT id, label, (1 - ({theme_col} <=> $1::vector))::float8 AS similarity \
             FROM claim_themes \
             WHERE {theme_col} IS NOT NULL \
             ORDER BY {theme_col} <=> $1::vector \
             LIMIT $2"
        );

        let rows = sqlx::query(&sql)
            .bind(query_vec)
            .bind(limit)
            .fetch_all(executor)
            .await
            .map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| {
                let id: Uuid = row.get("id");
                let label: String = row.get("label");
                let similarity: f64 = row.get("similarity");
                (id, label, similarity)
            })
            .collect();
        Ok(results)
    }

    /// The query's nearest themes by centroid whose centroid `viewer` may be
    /// served, as `(theme_id, label, similarity)`, nearest first.
    ///
    /// A theme qualifies when the viewer can read at least one of its current
    /// members (backlog 06f5c5b2, [`Self::list_summaries`]' rule) AND at least
    /// half of them (backlog 408e1f7a). A centroid is a mean over every member's
    /// embedding, and membership is assigned corpus-wide, so a theme whose
    /// members are mostly claims the viewer cannot read has a centroid that
    /// mostly encodes those claims; ranking by it would route the viewer by
    /// them, and a caller that names its shortlist (MCP `recall`'s
    /// `theme_leg.themes`, backlog a47df8ed) would publish the theme's id and
    /// label besides. [`Self::find_similar_themes_at_dim`] ranks every theme
    /// row and is for maintenance callers only.
    ///
    /// The half test needs the theme's total member count, which row security
    /// hides from the application login, so it is migration 393's SECURITY
    /// DEFINER `public.epigraph_theme_centroid_servable(theme, bypass,
    /// groups)`: one bit per theme, never the count. It is given the viewer's
    /// own binds and intersects them with what the stamped session reads, so
    /// it answers the same viewer the in-query predicate does on a maintenance
    /// connection serving a scoped viewer, and the arguments cannot widen an
    /// application session. The in-query `EXISTS` is kept beside it, so the
    /// "at least one readable member" half holds by this statement's own
    /// predicate as well as by the definer's.
    ///
    /// Both predicates sit OUTSIDE the ordered subquery (fenced by `OFFSET 0`,
    /// which also keeps the planner from pushing them into it), so they run on
    /// the nearest themes first and stop at `limit` qualifying rows; the
    /// `limit` slots go to themes the viewer may be served.
    ///
    /// Fixed-arity statement, not a splice: the definer takes the viewer's
    /// binds unconditionally, so the in-query predicate is the static form
    /// with the same two binds (`$3` bypass, `$4` groups).
    ///
    /// `centroid_dim` selects the column as in
    /// [`Self::find_similar_themes_at_dim`]; any other value is
    /// `DbError::InvalidData`.
    pub async fn find_similar_visible_themes_at_dim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        query_vec: &str,
        limit: i32,
        centroid_dim: u32,
    ) -> Result<Vec<(Uuid, String, f64)>, DbError> {
        let (theme_col, _) =
            centroid_columns_for_dim(centroid_dim).ok_or_else(|| DbError::InvalidData {
                reason: format!("unsupported centroid_dim: {centroid_dim} (must be 1536 or 3072)"),
            })?;

        // `c.is_current`, not `COALESCE(c.is_current, true)`: the column is
        // `NOT NULL DEFAULT true`; the bare form is `list_summaries`' predicate.
        let sql = format!(
            "SELECT s.id, s.label, s.similarity \
             FROM ( \
                 SELECT t.id, t.label, \
                        (t.{theme_col} <=> $1::vector) AS distance, \
                        (1 - (t.{theme_col} <=> $1::vector))::float8 AS similarity \
                 FROM claim_themes t \
                 WHERE t.{theme_col} IS NOT NULL \
                 ORDER BY t.{theme_col} <=> $1::vector, t.id \
                 OFFSET 0 \
             ) s \
             WHERE EXISTS ( \
                       SELECT 1 FROM claims c \
                       WHERE c.theme_id = s.id AND c.is_current \
                         AND ($3::bool OR c.visibility = 'public' \
                              OR c.owner_group_id = ANY($4::uuid[])) \
                   ) \
               AND public.epigraph_theme_centroid_servable(s.id, $3::bool, $4::uuid[]) \
             ORDER BY s.distance, s.id \
             LIMIT $2"
        );

        let rows = sqlx::query(&sql)
            .bind(query_vec) // $1
            .bind(limit) // $2
            .bind(viewer.bypass_bind()) // $3
            .bind(viewer.group_bind().unwrap_or(&[])) // $4
            .fetch_all(executor)
            .await
            .map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| {
                let id: Uuid = row.get("id");
                let label: String = row.get("label");
                let similarity: f64 = row.get("similarity");
                (id, label, similarity)
            })
            .collect();
        Ok(results)
    }

    /// Get claims within the specified themes, ranked by similarity to the query vector.
    ///
    /// Returns `(claim_id, content, similarity)` tuples ordered by descending similarity.
    ///
    /// Legacy 1536d-only convenience over [`Self::claims_in_themes_at_dim`].
    pub async fn claims_in_themes(
        pool: &PgPool,
        viewer: &crate::visibility::Viewer,
        theme_ids: &[Uuid],
        query_vec: &str,
        limit: i32,
    ) -> Result<Vec<(Uuid, String, f64)>, DbError> {
        Self::claims_in_themes_at_dim(pool, viewer, theme_ids, query_vec, limit, 1536, false).await
    }

    /// Dim-aware variant of [`Self::claims_in_themes`].
    ///
    /// `centroid_dim` selects the per-claim embedding column: `1536` →
    /// `claims.embedding`, `3072` → `claims.embedding_3072`. Any other value
    /// returns `DbError::InvalidData`. The same dim gate that protects
    /// `find_similar_themes_at_dim` protects this method — column names
    /// reach the SQL only through the `1536|3072` match in
    /// [`centroid_columns_for_dim`], so the `format!`-interpolated string
    /// cannot carry user input.
    ///
    /// When `paragraph_only` is true, restricts to `level=2` claims (the
    /// hierarchical-paragraph level). MCP `recall_with_context` passed `true`
    /// until drain U082 made its seed the whole corpus; it and REST now both
    /// pass `false`.
    ///
    /// Retained at its original arity as a delegating wrapper over
    /// [`Self::claims_in_themes_at_dim_since`].
    ///
    /// The rationale that arity was retained FOR no longer applies, and saying
    /// so is cheaper than letting the next reader re-derive it: the REST
    /// `/api/v1/search/semantic?diverse=true` route used to reach this through
    /// an `epigraph_engine::diverse_retrieval` wrapper, since deleted, and
    /// PR-29 re-pointed it at [`Self::claims_in_themes_at_dim_since`] directly
    /// on a viewer-stamped connection. This method is still called — by
    /// [`Self::claims_in_themes`], the legacy 1536d convenience above — so it is
    /// not orphaned; only the REST justification is spent.
    pub async fn claims_in_themes_at_dim(
        pool: &PgPool,
        viewer: &crate::visibility::Viewer,
        theme_ids: &[Uuid],
        query_vec: &str,
        limit: i32,
        centroid_dim: u32,
        paragraph_only: bool,
    ) -> Result<Vec<(Uuid, String, f64)>, DbError> {
        let mut conn = pool.acquire().await?;
        Self::claims_in_themes_at_dim_since(
            &mut conn,
            viewer,
            theme_ids,
            query_vec,
            limit,
            centroid_dim,
            paragraph_only,
            None,
        )
        .await
    }

    /// [`Self::claims_in_themes_at_dim`] plus an optional
    /// `created_at >= since` window.
    ///
    /// This is the diverse-retrieval candidate source, and it bypasses
    /// `ClaimRepository::search_by_embedding` entirely — so a `since` wired
    /// only into the flat ANN would be silently ignored whenever
    /// `diverse=true`. That is precisely the bug class the existing
    /// `paper_doi_filter` path exhibited (the MCP tool now rejects that
    /// combination, backlog a2991ea6); the window must not become the second
    /// instance of it.
    ///
    /// Current claims only, by its own `is_current` predicate, as are
    /// [`Self::claims_in_theme_exact_at_dim`] and
    /// [`Self::nearest_theme_coverage_since`]: like the flat seed query
    /// (`ClaimRepository::search_by_embedding_since_conn`, backlog 7720cb7a),
    /// the diverse reads no longer rely on `chk_deprecated_no_embedding`
    /// alone to keep a retired claim out of recall.
    ///
    /// Runs with an iterative HNSW scan (backlog a507966d): see
    /// [`begin_iterative_hnsw`], retried exact when it comes back short (backlog
    /// 28b79b1e, see `vector_scan`). Takes a connection rather than an executor
    /// because the scan settings need a (rolled-back) transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn claims_in_themes_at_dim_since(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        theme_ids: &[Uuid],
        query_vec: &str,
        limit: i32,
        centroid_dim: u32,
        paragraph_only: bool,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<(Uuid, String, f64)>, DbError> {
        let (_, claim_col) =
            centroid_columns_for_dim(centroid_dim).ok_or_else(|| DbError::InvalidData {
                reason: format!("unsupported centroid_dim: {centroid_dim} (must be 1536 or 3072)"),
            })?;

        let level_clause = if paragraph_only {
            " AND (c.properties->>'level')::int = 2"
        } else {
            ""
        };

        let sql = format!(
            "SELECT c.id, c.content, (1 - (c.{claim_col} <=> $2::vector))::float8 AS similarity \
             FROM claims c \
             WHERE c.theme_id = ANY($1) \
               AND c.{claim_col} IS NOT NULL \
               AND c.is_current \
               AND ($4::timestamptz IS NULL OR c.created_at >= $4::timestamptz)\
               {level_clause} \
               /* {{VISIBILITY:c}} */ \
             ORDER BY c.{claim_col} <=> $2::vector \
             LIMIT $3"
        );
        // Doubled braces above: this is a `format!` template, so `{{` emits the
        // single brace `Viewer::splice` looks for.
        let sql = viewer.splice(&sql, 5);

        // A macro, not a closure: a closure returning a query that borrows its
        // captures, held across `.await`, makes the future not `Send`.
        macro_rules! build {
            () => {{
                let mut vq = sqlx::query(&sql)
                    .bind(theme_ids)
                    .bind(query_vec)
                    .bind(limit)
                    .bind(since);
                if let Some(g) = viewer.group_bind() {
                    vq = vq.bind(g);
                }
                vq
            }};
        }
        let mut tx = begin_iterative_hnsw(conn, i64::from(limit)).await?;
        let fetched = build!().fetch_all(&mut *tx).await;
        tx.rollback().await?;
        let mut rows = fetched?;
        // A short first pass may be `hnsw.max_scan_tuples` cutting the scan
        // off (backlog 28b79b1e): retry it exact. The 3072-d column has no
        // HNSW index, so its first pass was already exact.
        if claim_col == "embedding" && rows.len() < usize::try_from(limit).unwrap_or(0) {
            let mut tx = begin_exact_vector_scan(conn).await?;
            let retried = build!().fetch_all(&mut *tx).await;
            tx.rollback().await?;
            rows = exact_retry_or_first_pass(retried, rows, "claims_in_themes_at_dim_since")?;
        }

        let results = rows
            .iter()
            .map(|row| {
                let id: Uuid = row.get("id");
                let content: String = row.get("content");
                let similarity: f64 = row.get("similarity");
                (id, content, similarity)
            })
            .collect();
        Ok(results)
    }

    /// Candidates for a PINNED diverse request: one theme's members,
    /// viewer-filtered, ranked by exact distance at `centroid_dim`.
    ///
    /// Exact because the member set is materialized before ordering: the
    /// `members` CTE is `MATERIALIZED` and carries no `ORDER BY`, so no HNSW
    /// scan (whose post-filter under-fill [`Self::claims_in_themes_at_dim_since`]
    /// has to counter with an iterative scan, bounded by
    /// `hnsw.max_scan_tuples`) can serve it. `min_similarity` and `since` are applied in SQL, inside
    /// the candidate set and above the `LIMIT`.
    ///
    /// Returns `(claim_id, content, similarity)` ordered by descending
    /// similarity, ties broken by id. Reads no belief column. The column comes
    /// from [`centroid_columns_for_dim`], the only path by which a name reaches
    /// the `format!`-built SQL; any dim other than 1536 or 3072 is
    /// `DbError::InvalidData`.
    #[allow(clippy::too_many_arguments)]
    pub async fn claims_in_theme_exact_at_dim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        theme_id: Uuid,
        query_vec: &str,
        limit: i32,
        centroid_dim: u32,
        since: Option<DateTime<Utc>>,
        min_similarity: f64,
    ) -> Result<Vec<(Uuid, String, f64)>, DbError> {
        let (_, claim_col) =
            centroid_columns_for_dim(centroid_dim).ok_or_else(|| DbError::InvalidData {
                reason: format!("unsupported centroid_dim: {centroid_dim} (must be 1536 or 3072)"),
            })?;

        let sql = format!(
            "WITH members AS MATERIALIZED ( \
                 SELECT c.id, (c.{claim_col} <=> $2::vector) AS dist \
                 FROM claims c \
                 WHERE c.theme_id = $1 \
                   AND c.{claim_col} IS NOT NULL \
                   AND c.is_current \
                   AND ($4::timestamptz IS NULL OR c.created_at >= $4::timestamptz) \
                   /* {{VISIBILITY:c}} */ \
             ), \
             top AS ( \
                 SELECT id, dist FROM members \
                 WHERE 1 - dist >= $5 \
                 ORDER BY dist, id \
                 LIMIT $3 \
             ) \
             SELECT c.id, c.content, (1 - t.dist)::float8 AS similarity \
             FROM top t JOIN claims c ON c.id = t.id \
             WHERE c.{claim_col} IS NOT NULL /* {{VISIBILITY:c}} */ \
             ORDER BY t.dist, t.id"
        );
        // Doubled braces above: a `format!` template. Both markers bind `$6`.
        let sql = viewer.splice(&sql, 6);

        let mut vq = sqlx::query(&sql)
            .bind(theme_id) // $1
            .bind(query_vec) // $2
            .bind(limit) // $3
            .bind(since) // $4
            .bind(min_similarity); // $5
        if let Some(g) = viewer.group_bind() {
            vq = vq.bind(g); // $6
        }
        let rows = vq.fetch_all(executor).await.map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| {
                let id: Uuid = row.get("id");
                let content: String = row.get("content");
                let similarity: f64 = row.get("similarity");
                (id, content, similarity)
            })
            .collect();
        Ok(results)
    }

    /// Measure how much of a query's nearest neighbourhood diverse mode can
    /// reach through its theme shortlist.
    ///
    /// Takes the `k` claims nearest `query_vec` in the candidate space
    /// [`Self::claims_in_themes_at_dim_since`] draws from — same
    /// `paragraph_only` level filter, same `since` window, same viewer
    /// predicate — but WITHOUT the theme restriction, and reports how many of
    /// them diverse mode could return: members of `shortlist` (the themes the
    /// theme lookup picked) that carry an embedding at `reachable_dim`, the
    /// dimension the candidate query ranks by. See
    /// [`NeighbourhoodThemeCoverage`].
    ///
    /// Counting shortlist membership, not membership in any theme, is
    /// deliberate: the candidate query is `theme_id = ANY(shortlist)`, so a
    /// neighbour that sits in a theme outside the shortlist is exactly as
    /// invisible to diverse mode as an unthemed one.
    ///
    /// `neighbourhood_dim` picks the embedding column the neighbourhood is
    /// ordered by. It may differ from `reachable_dim`: the REST route probes
    /// on the 1536-d column (which carries the ANN index; the 3072-d column
    /// has none, so ordering by it scans every row that has one) and checks
    /// 3072-d reachability per probed row. `query_vec` must be at
    /// `neighbourhood_dim`.
    ///
    /// Per-query rather than a corpus-wide ratio on purpose: a corpus can be
    /// mostly unthemed while a given query's neighbourhood is fully themed, and
    /// vice versa. It is also tenancy-neutral — it counts only rows the viewer
    /// can see — and data-independent (no stored statistic to go stale).
    ///
    /// Takes the caller's viewer-stamped connection (the REST route's and the
    /// MCP pipeline's), and runs with an iterative HNSW scan (backlog
    /// a507966d, see [`begin_iterative_hnsw`]): without it, `k` rows the viewer
    /// cannot read sitting nearer the query exhausted the plain scan's
    /// `ef_search` window before the visibility predicate ran, so `probed`
    /// fell (to 0 at 40 such rows) and the guard's diverse-or-flat decision
    /// was made by rows the viewer cannot see.
    #[allow(clippy::too_many_arguments)]
    pub async fn nearest_theme_coverage_since(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_vec: &str,
        neighbourhood_dim: u32,
        shortlist: &[Uuid],
        reachable_dim: u32,
        k: i32,
        paragraph_only: bool,
        since: Option<DateTime<Utc>>,
    ) -> Result<NeighbourhoodThemeCoverage, DbError> {
        let unsupported = |dim: u32| DbError::InvalidData {
            reason: format!("unsupported centroid_dim: {dim} (must be 1536 or 3072)"),
        };
        let (_, nn_col) = centroid_columns_for_dim(neighbourhood_dim)
            .ok_or_else(|| unsupported(neighbourhood_dim))?;
        let (_, reach_col) =
            centroid_columns_for_dim(reachable_dim).ok_or_else(|| unsupported(reachable_dim))?;

        let level_clause = if paragraph_only {
            " AND (c.properties->>'level')::int = 2"
        } else {
            ""
        };

        // The nearest-k subquery is ordered and limited BEFORE anything is
        // counted, so the reachability test cannot change which rows are
        // probed. An unthemed claim has a NULL theme_id, for which `= ANY`
        // yields NULL and the FILTER excludes it.
        let sql = format!(
            "SELECT COUNT(*)::int8 AS probed, \
                    COUNT(*) FILTER (WHERE nn.reachable)::int8 AS reachable \
             FROM ( \
                 SELECT (c.theme_id = ANY($4::uuid[]) AND c.{reach_col} IS NOT NULL) AS reachable \
                 FROM claims c \
                 WHERE c.{nn_col} IS NOT NULL \
                   AND c.is_current \
                   AND ($3::timestamptz IS NULL OR c.created_at >= $3::timestamptz)\
                   {level_clause} \
                   /* {{VISIBILITY:c}} */ \
                 ORDER BY c.{nn_col} <=> $1::vector \
                 LIMIT $2 \
             ) nn"
        );
        let sql = viewer.splice(&sql, 5);

        // A macro, not a closure: a closure returning a query that borrows its
        // captures, held across `.await`, makes the future not `Send`.
        macro_rules! build {
            () => {{
                let mut q = sqlx::query(&sql)
                    .bind(query_vec)
                    .bind(k)
                    .bind(since)
                    .bind(shortlist);
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g);
                }
                q
            }};
        }
        let coverage = |row: sqlx::postgres::PgRow| NeighbourhoodThemeCoverage {
            probed: row.get("probed"),
            reachable: row.get("reachable"),
        };
        let mut tx = begin_iterative_hnsw(conn, i64::from(k)).await?;
        let fetched = build!().fetch_one(&mut *tx).await;
        tx.rollback().await?;
        let first = coverage(fetched?);
        // Fewer than `k` probed may be `hnsw.max_scan_tuples` cutting the
        // scan off (backlog 28b79b1e): retry it exact. The 3072-d column has
        // no HNSW index, so its first pass was already exact.
        if nn_col == "embedding" && first.probed < i64::from(k) {
            let mut tx = begin_exact_vector_scan(conn).await?;
            let retried = build!().fetch_one(&mut *tx).await.map(coverage);
            tx.rollback().await?;
            return exact_retry_or_first_pass(retried, first, "nearest_theme_coverage_since");
        }
        Ok(first)
    }

    /// Find claims with high boundary_ratio and centroid_distance from claim_clusters.
    ///
    /// These are candidates for theme reassignment — they sit on cluster boundaries
    /// and are far from their assigned centroid.
    pub async fn find_boundary_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        min_boundary_ratio: f64,
        min_centroid_distance: f64,
        limit: i64,
    ) -> Result<Vec<BoundaryClaimRow>, DbError> {
        let sql = viewer.splice(
            "SELECT cc.claim_id, c.theme_id, cc.boundary_ratio, cc.centroid_distance, \
                    LEFT(c.content, 120) AS content_preview \
             FROM claim_clusters cc \
             JOIN claims c ON c.id = cc.claim_id \
             WHERE cc.boundary_ratio > $1 \
               AND cc.centroid_distance > $2 \
               /* {VISIBILITY:c} */ /* {VISIBILITY:cc} */ \
             ORDER BY cc.boundary_ratio DESC \
             LIMIT $3",
            4,
        );
        let mut vq = sqlx::query(&sql)
            .bind(min_boundary_ratio)
            .bind(min_centroid_distance)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            vq = vq.bind(g);
        }
        let rows = vq.fetch_all(executor).await.map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| BoundaryClaimRow {
                claim_id: row.get("claim_id"),
                theme_id: row.get("theme_id"),
                boundary_ratio: row.get("boundary_ratio"),
                centroid_distance: row.get("centroid_distance"),
                content_preview: row.get("content_preview"),
            })
            .collect();
        Ok(results)
    }

    /// Unassign a claim from its theme (set theme_id = NULL).
    ///
    /// Used when no existing theme is a good fit — the claim becomes an outlier
    /// that Phase 5 (detect new theme candidates) can pick up.
    ///
    /// Runs as `viewer` on its stamped connection and answers whether a row
    /// matched, exactly as [`Self::assign_claim`].
    ///
    /// # Errors
    /// As [`Self::assign_claim`].
    pub async fn unassign_claim(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice_write(
            "UPDATE claims AS c SET theme_id = NULL, updated_at = NOW() \
              WHERE c.id = $1 /* {WRITABLE:c} */",
            2,
        );
        let mut q = sqlx::query(&sql).bind(claim_id);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.execute(&mut *conn).await?.rows_affected() > 0)
    }

    /// Get the cosine distance from a claim's embedding to its current theme centroid.
    ///
    /// Returns `None` if the claim has no theme, no embedding, or the theme has no centroid.
    pub async fn get_claim_theme_distance<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Option<f64>, DbError> {
        let sql = viewer.splice(
            "SELECT (ct.centroid <=> c.embedding)::float8 AS distance \
             FROM claims c \
             JOIN claim_themes ct ON c.theme_id = ct.id \
             WHERE c.id = $1 \
               AND c.embedding IS NOT NULL \
               AND ct.centroid IS NOT NULL \
               /* {VISIBILITY:c} */",
            2,
        );
        let mut vq = sqlx::query(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            vq = vq.bind(g);
        }
        let row = vq.fetch_optional(executor).await.map_err(DbError::from)?;

        Ok(row.map(|r| r.get::<f64, _>("distance")))
    }

    /// Get a claim's embedding as a pgvector string for use in
    /// [`Self::find_similar_themes_at_dim`].
    ///
    /// Returns `None` if the claim has no embedding.
    pub async fn get_claim_embedding_str<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        let sql = viewer.splice(
            "SELECT embedding::text AS emb_str FROM claims WHERE id = $1 AND embedding IS NOT NULL /* {VISIBILITY:claims} */",
            2,
        );
        let mut vq = sqlx::query(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            vq = vq.bind(g);
        }
        let row = vq.fetch_optional(executor).await.map_err(DbError::from)?;

        Ok(row.map(|r| r.get::<String, _>("emb_str")))
    }

    /// Assign one batch of unthemed claims to their nearest theme centroid.
    ///
    /// Uses a CTE: find current claims with embeddings but no theme_id, assign
    /// each to the nearest theme centroid via pgvector `<=>`. Returns count assigned.
    /// Call in a loop until it returns 0. A batch takes the lowest ids first,
    /// so which claims a capped run places is determined, and
    /// [`Self::preview_unthemed_assignment`] can preview them.
    pub async fn assign_unthemed_batch<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        _viewer: &crate::visibility::Viewer,
        batch_size: i64,
    ) -> Result<i64, DbError> {
        let row = sqlx::query(
            "-- VISIBILITY-EXEMPT: corpus-wide theme clustering maintenance, SystemReason::ThemeClustering.\n             -- A theme centroid is an average over EVERY member claim; computing it\n             -- per-viewer would give each tenant a different, wrong centroid for the\n             -- same theme row and make assignment non-deterministic. Takes a viewer\n             -- so the exemption is visible at the call site.\n             WITH unthemed AS ( \
                SELECT id, embedding \
                FROM claims \
                WHERE embedding IS NOT NULL AND theme_id IS NULL \
                  AND COALESCE(is_current, true) \
                ORDER BY id \
                LIMIT $1 \
            ), \
            nearest AS ( \
                SELECT u.id AS claim_id, \
                       (SELECT ct.id FROM claim_themes ct \
                        WHERE ct.centroid IS NOT NULL \
                        ORDER BY ct.centroid <=> u.embedding \
                        LIMIT 1) AS theme_id \
                FROM unthemed u \
            ) \
            UPDATE claims c \
            SET theme_id = n.theme_id, updated_at = NOW() \
            FROM nearest n \
            WHERE c.id = n.claim_id AND n.theme_id IS NOT NULL \
            RETURNING c.id",
        )
        .bind(batch_size)
        .fetch_all(executor)
        .await
        .map_err(DbError::from)?;

        Ok(row.len() as i64)
    }

    /// What [`Self::assign_unthemed_batch`] WOULD do, computed read-only: for
    /// every current claim with an embedding and no theme that `viewer` may read, the
    /// theme whose centroid is nearest (the same `<=>` ordering the writer
    /// uses), counted per theme, largest first. `limit` caps how many unthemed
    /// claims are looked at (`None`: all of them); with a cap they are the lowest
    /// ids, the order the writer takes them in, so a capped preview covers the
    /// claims a run capped at the same number places.
    ///
    /// A row with `theme_id = None` counts claims no theme can take because no
    /// theme has a centroid (the writer leaves those unthemed).
    ///
    /// The operator CLI `assign_unthemed_themes` reports this in its dry run,
    /// on the maintenance connection with a bypass viewer, where the predicate
    /// is empty and the preview covers every team's claims.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn preview_unthemed_assignment<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        limit: Option<i64>,
    ) -> Result<Vec<UnthemedAssignmentPreviewRow>, DbError> {
        let sql = viewer.splice(
            "WITH unthemed AS ( \
                 SELECT c.embedding FROM claims c \
                  WHERE c.theme_id IS NULL AND c.embedding IS NOT NULL \
                    AND COALESCE(c.is_current, true) \
                    /* {VISIBILITY:c} */ \
                  ORDER BY c.id \
                  LIMIT $1 \
             ), nearest AS ( \
                 SELECT (SELECT ct.id FROM claim_themes ct \
                          WHERE ct.centroid IS NOT NULL \
                          ORDER BY ct.centroid <=> u.embedding \
                          LIMIT 1) AS theme_id \
                   FROM unthemed u \
             ) \
             SELECT n.theme_id, t.label, COUNT(*)::int8 AS claims \
               FROM nearest n \
               LEFT JOIN claim_themes t ON t.id = n.theme_id \
              GROUP BY n.theme_id, t.label \
              ORDER BY claims DESC, n.theme_id",
            2,
        );
        let mut q = sqlx::query(&sql).bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await.map_err(DbError::from)?;
        Ok(rows
            .iter()
            .map(|row| UnthemedAssignmentPreviewRow {
                theme_id: row.get("theme_id"),
                label: row.get("label"),
                claims: row.get("claims"),
            })
            .collect())
    }

    /// Recompute `centroid` (1536) and `claim_count` over EVERY embedded member
    /// of each theme in `only` (`None`: of every theme), in one statement, and
    /// return the themes written, largest first.
    ///
    /// Takes no viewer and refuses a session that is not privileged. A
    /// centroid is one value shared by every reader of the theme, so it must
    /// average every member; an application connection sees only some of them
    /// and would store a partial value (backlog ea506ff9). The operator CLI
    /// `recompute_theme_centroids` runs this on the maintenance connection.
    ///
    /// A theme with no embedded member is left as it is and not returned
    /// ([`Self::settle_seal_emptied_themes`] owns that case).
    ///
    /// The transaction is its own (`conn` must not be in one) and holds the
    /// global privatization batch lock
    /// ([`PrivatizationRepository::begin_batch_conn`]): without it, a seal that
    /// commits while the averages are being read would have its own recompute
    /// overwritten by one that still includes the sealed vector. A
    /// privatization batch that starts meanwhile fails on its lock timeout and
    /// is retried. The statement is bounded at 15 minutes.
    ///
    /// # Errors
    /// `DbError::InvalidData` on a session that is not privileged, or a failed
    /// statement (the batch lock's timeout included); nothing is written
    /// either way.
    pub async fn recompute_centroids(
        conn: &mut sqlx::PgConnection,
        only: Option<&[Uuid]>,
    ) -> Result<Vec<RecomputedThemeRow>, DbError> {
        super::claim::require_privileged_session(&mut *conn, "recomputing theme centroids").await?;
        // READ COMMITTED, whatever the login's default: the averages must be
        // read after the lock is held, not on an earlier snapshot.
        let mut tx = conn
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(DbError::from)?;
        PrivatizationRepository::begin_batch_conn(&mut tx).await?;
        sqlx::query("SET LOCAL statement_timeout = '15min'")
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
        let rows: Vec<(Uuid, String, i32)> = sqlx::query_as(
            r"
            UPDATE public.claim_themes t
               SET centroid = m.centroid, claim_count = m.n, updated_at = now()
              FROM (SELECT c.theme_id, avg(c.embedding)::vector(1536) AS centroid,
                           count(*)::int4 AS n
                      FROM public.claims c
                     WHERE c.theme_id IS NOT NULL AND c.embedding IS NOT NULL
                       AND ($1::uuid[] IS NULL OR c.theme_id = ANY($1))
                     GROUP BY c.theme_id) m
             WHERE t.id = m.theme_id
            RETURNING t.id, t.label, t.claim_count
            ",
        )
        .bind(only)
        .fetch_all(&mut *tx)
        .await
        .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
        let mut out: Vec<RecomputedThemeRow> = rows
            .into_iter()
            .map(|(id, label, claim_count)| RecomputedThemeRow {
                id,
                label,
                claim_count,
            })
            .collect();
        out.sort_by_key(|r| (std::cmp::Reverse(r.claim_count), r.id));
        Ok(out)
    }

    /// What [`Self::recompute_centroids`] would write, read-only: the same
    /// themes with the count each would get, in the same order.
    ///
    /// # Errors
    /// As [`Self::recompute_centroids`].
    pub async fn preview_recompute_centroids(
        conn: &mut sqlx::PgConnection,
        only: Option<&[Uuid]>,
    ) -> Result<Vec<RecomputedThemeRow>, DbError> {
        super::claim::require_privileged_session(&mut *conn, "counting every theme member").await?;
        let rows: Vec<(Uuid, String, i32)> = sqlx::query_as(
            r"
            SELECT t.id, t.label, count(*)::int4 AS n
              FROM public.claim_themes t
              JOIN public.claims c ON c.theme_id = t.id AND c.embedding IS NOT NULL
             WHERE $1::uuid[] IS NULL OR t.id = ANY($1)
             GROUP BY t.id, t.label
             ORDER BY n DESC, t.id
            ",
        )
        .bind(only)
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(|(id, label, claim_count)| RecomputedThemeRow {
                id,
                label,
                claim_count,
            })
            .collect())
    }

    /// The themes with no centroid, classified, read-only (backlog 288801f8):
    /// what [`Self::settle_seal_emptied_themes`] would re-seed, retire and
    /// leave alone.
    ///
    /// A theme counts as emptied by a seal only when a
    /// [`SEAL_THEMES_TOUCHED_EVENT`] record names it. A NULL centroid alone
    /// is not enough: [`Self::create`] writes a theme before its centroid.
    /// Takes no viewer, because a filtered answer would be wrong in the
    /// unsafe direction: a theme whose embedded members the caller cannot see
    /// would be listed for retirement. The session check below stands instead.
    ///
    /// # Errors
    /// `DbError::InvalidData` on a session that is not privileged (it could
    /// read neither the records nor every member), or a failed statement.
    pub async fn seal_emptied_themes(
        conn: &mut sqlx::PgConnection,
    ) -> Result<SealEmptiedThemes, DbError> {
        super::claim::require_privileged_session(&mut *conn, "listing the themes a seal emptied")
            .await?;
        let rows: Vec<(Uuid, bool, bool, bool)> = sqlx::query_as(
            r"
            SELECT t.id,
                   EXISTS (SELECT 1 FROM public.claims c
                            WHERE c.theme_id = t.id AND c.embedding IS NOT NULL),
                   t.centroid_3072 IS NOT NULL
                   OR EXISTS (SELECT 1 FROM public.claims c
                               WHERE c.theme_id = t.id AND c.embedding_3072 IS NOT NULL),
                   EXISTS (SELECT 1 FROM public.security_events e
                            WHERE e.event_type = $1
                              AND e.details -> $2 ? t.id::text)
              FROM public.claim_themes t
             WHERE t.centroid IS NULL
             ORDER BY t.id
            ",
        )
        .bind(SEAL_THEMES_TOUCHED_EVENT)
        .bind(SEAL_TOUCHED_THEME_IDS_KEY)
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)?;
        let mut out = SealEmptiedThemes::default();
        for (id, has_embedded_member, used_at_3072, recorded) in rows {
            match (recorded, has_embedded_member, used_at_3072) {
                (false, _, _) => out.unrecorded.push(id),
                (true, true, _) => out.reseed.push(id),
                (true, false, true) => out.kept_3072.push(id),
                (true, false, false) => out.retire.push(id),
            }
        }
        Ok(out)
    }

    /// Settle the themes a privatization seal left with no centroid (backlog
    /// 288801f8), in one transaction, and return what was done:
    ///
    /// * one that holds an embedded member again (a member that was waiting
    ///   for its embedding got one) is RE-SEEDED: its centroid and count are
    ///   recomputed with [`Self::recompute_centroids`]'s
    ///   definitions, so it takes claims again;
    /// * one that still holds none, at 1536 or at 3072 dimensions, and has no
    ///   `centroid_3072`, is RETIRED: its members become unthemed (the
    ///   unthemed-assignment sweep places each one once it is embedded at
    ///   1536 dimensions), and the row is deleted.
    ///   Its layout, map-level and neighbourhood rows go with it (`ON DELETE
    ///   CASCADE`), and so does its label, which may still summarise the
    ///   sealed text and has no public embedded member left to be re-derived
    ///   from.
    ///
    /// `max_retired` bounds what one call deletes: with more themes than that
    /// to retire, NONE is retired and all of them are returned in
    /// [`SettledThemes::over_limit`]; the re-seeds still happen.
    ///
    /// Idempotent. Nothing else is touched ([`SettledThemes::kept_3072`] and
    /// [`SettledThemes::unrecorded`] are returned, not acted on). An unseal does not bring a retired theme
    /// back; the unsealed claim is themed by the same sweep.
    ///
    /// `viewer` gates the untheme by write authority (`WRITABLE`): a theme with
    /// a member it may not write keeps that member and its row. The nightly
    /// passes its maintenance viewer, which may write every claim.
    ///
    /// The transaction is its own (`conn` must not be in one), at READ
    /// COMMITTED, and opens with [`PrivatizationRepository::begin_batch_conn`],
    /// as every privatization batch does: its lock timeout and statement
    /// timeout, then the one global batch lock, before the themes are listed.
    /// So a settle and a privatization batch never run at the same time, and
    /// the listing reads what the last batch committed. A batch that holds the
    /// lock past the timeout fails this call; the next one tries again.
    ///
    /// Other writers do not take that lock, so each write re-checks its own
    /// condition: a theme that got a centroid meanwhile is left as it is, a
    /// member that got an embedding keeps its theme, and a theme that holds a
    /// member at the delete keeps its row and is left out of
    /// [`SettledThemes::retired`]. A member still being assigned to a theme when its
    /// row is deleted fails the foreign key, which rolls the whole settle back.
    ///
    /// # Errors
    /// `DbError::InvalidData` on a session that is not privileged, or a failed
    /// statement (the batch lock's timeout included); nothing is written
    /// either way.
    pub async fn settle_seal_emptied_themes(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        max_retired: usize,
    ) -> Result<SettledThemes, DbError> {
        // READ COMMITTED, whatever the login's default: above it the snapshot
        // of the statement that waits for the lock would serve the listing too.
        let mut tx = conn
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(DbError::from)?;
        // First: the listing below must be read under the batch lock.
        PrivatizationRepository::begin_batch_conn(&mut tx).await?;
        let found = Self::seal_emptied_themes(&mut tx).await?;
        let mut done = SettledThemes {
            kept_3072: found.kept_3072,
            unrecorded: found.unrecorded,
            ..SettledThemes::default()
        };
        if !found.reseed.is_empty() {
            done.reseeded = sqlx::query_scalar(
                r"
                UPDATE public.claim_themes t
                   SET centroid = m.centroid, claim_count = m.n, updated_at = now()
                  FROM (SELECT c.theme_id, avg(c.embedding)::vector(1536) AS centroid,
                               count(*)::int4 AS n
                          FROM public.claims c
                         WHERE c.theme_id = ANY($1) AND c.embedding IS NOT NULL
                         GROUP BY c.theme_id) m
                 WHERE t.id = m.theme_id AND t.centroid IS NULL
                RETURNING t.id
                ",
            )
            .bind(&found.reseed)
            .fetch_all(&mut *tx)
            .await
            .map_err(DbError::from)?;
            done.reseeded.sort_unstable();
        }
        if found.retire.len() > max_retired {
            done.over_limit = found.retire;
        } else if !found.retire.is_empty() {
            let sql = viewer.splice_write(
                "UPDATE public.claims AS c SET theme_id = NULL, updated_at = now() \
                  WHERE c.theme_id = ANY($1) AND c.embedding IS NULL \
                    AND c.embedding_3072 IS NULL /* {WRITABLE:c} */ \
                 RETURNING c.id",
                2,
            );
            let mut untheme = sqlx::query_scalar(&sql).bind(&found.retire);
            if let Some(w) = viewer.writable_bind() {
                untheme = untheme.bind(w);
            }
            done.unthemed_claims = untheme.fetch_all(&mut *tx).await.map_err(DbError::from)?;
            done.unthemed_claims.sort_unstable();
            done.retired = sqlx::query_scalar(
                r"
                DELETE FROM public.claim_themes t
                 WHERE t.id = ANY($1)
                   AND t.centroid IS NULL
                   AND t.centroid_3072 IS NULL
                   AND NOT EXISTS (SELECT 1 FROM public.claims c WHERE c.theme_id = t.id)
                RETURNING t.id
                ",
            )
            .bind(&found.retire)
            .fetch_all(&mut *tx)
            .await
            .map_err(DbError::from)?;
            done.retired.sort_unstable();
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(done)
    }

    /// Which of `parts`, the new themes of a theme-cap split of `parents`,
    /// exist: all of them when the split's one transaction committed, none
    /// when it did not.
    ///
    /// The split locks each parent row `FOR UPDATE` until its transaction
    /// ends, so this first waits for those rows (30 seconds at most): a split
    /// whose process has died while the server still ends its transaction is
    /// read after that end, not before it.
    ///
    /// # Errors
    /// [`DbError`] for a failed statement, the lock timeout included.
    pub async fn existing_split_parts(
        conn: &mut sqlx::PgConnection,
        parents: &[Uuid],
        parts: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        // READ COMMITTED, whatever the login's default: the read of the parts
        // must not use the snapshot of the statement that waits.
        let mut tx = conn
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(DbError::from)?;
        sqlx::query("SET LOCAL lock_timeout = '30s'")
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
        sqlx::query(
            "SELECT id FROM public.claim_themes WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
        )
        .bind(parents)
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;
        let found =
            sqlx::query_scalar("SELECT id FROM public.claim_themes WHERE id = ANY($1) ORDER BY id")
                .bind(parts)
                .fetch_all(&mut *tx)
                .await
                .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(found)
    }

    /// The themes a split made that no clustering run has covered yet, as
    /// `(part, the theme it was split from, when it was made)`, oldest first.
    ///
    /// A split writes `properties.split_of` on every part; the part that keeps
    /// the parent's id names itself there and is not listed on its own. A part
    /// is covered once one Louvain run newer than its row, whoever asked for
    /// it, holds neighbourhoods of the part and of the theme it was split from.
    /// A run whose neighbourhood pass failed, wholly or for one of the two, is
    /// stored all the same and does not cover them. A theme with no claim to
    /// place ([`neighborhood_member_sql`]) gets no neighbourhood and is not
    /// waited for. Both times are the start of their transaction, so a run that
    /// began while a split was still open counts as newer than it.
    ///
    /// # Errors
    /// [`DbError`] for a failed statement.
    pub async fn split_parts_without_newer_run(
        conn: &mut sqlx::PgConnection,
    ) -> Result<Vec<(Uuid, String, chrono::DateTime<chrono::Utc>)>, DbError> {
        sqlx::query_as(&format!(
            "SELECT t.id, t.properties->>'split_of', t.created_at \
               FROM public.claim_themes t \
              WHERE t.properties->>'split_of' <> t.id::text \
                AND NOT EXISTS ( \
                    SELECT 1 FROM public.graph_cluster_runs r \
                     WHERE r.algo = 'louvain' AND r.completed_at > t.created_at \
                       AND NOT EXISTS ( \
                           SELECT 1 FROM public.claim_themes x \
                            WHERE x.id::text IN (t.id::text, t.properties->>'split_of') \
                              AND NOT EXISTS (SELECT 1 FROM public.graph_neighborhoods n \
                                               WHERE n.run_id = r.run_id AND n.theme_id = x.id) \
                              AND EXISTS (SELECT 1 FROM public.claims c \
                                           WHERE c.theme_id = x.id AND {member}))) \
              ORDER BY t.created_at, t.id",
            member = neighborhood_member_sql("c"),
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)
    }

    /// One page of the themes overview for `viewer`: every theme with at least
    /// one CURRENT member the viewer can read, with that live count, ordered
    /// `member_count DESC, id ASC` (backlog 57917c13).
    ///
    /// Themes with no readable member are ABSENT, not zero (owner ruling A1):
    /// a zero row would publish the id and label of an all-private theme. The
    /// stale `claim_themes.claim_count` column is not read, under any name.
    /// `claim_themes` is not a tenancy table; only the counts, and through them
    /// which theme rows appear, narrow. The LABEL is not narrowed; the theme
    /// scripts build it from public members only, but one stored before that
    /// rule may be derived from members the viewer cannot read (the label
    /// residual on `D-PR16-theme-cluster-viewer-scope`).
    ///
    /// `limit` is clamped to `1..=THEME_OVERVIEW_PAGE_MAX`. `after` is a pure
    /// keyset position: one naming a count or id that no longer exists returns
    /// the rows after that position, possibly none. `total` is reported on
    /// every page, an empty one included.
    ///
    /// One statement: one `GROUP BY theme_id` pass over the themed current
    /// claims (served by migration 196's covering partial index), the page
    /// cut from it, and the total counted from the same materialised CTE.
    pub async fn overview_page<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        after: Option<ThemeOverviewCursor>,
        limit: i64,
    ) -> Result<ThemeOverviewPage, DbError> {
        let limit = limit.clamp(1, THEME_OVERVIEW_PAGE_MAX);
        // `c.is_current`, not the `COALESCE(c.is_current, true)` the
        // neighbouring reads use: the column is `NOT NULL DEFAULT true`
        // (001_initial_schema.sql), so the two agree on every row, and only
        // the bare form lets the planner prove migration 196's partial-index
        // predicate (implication is checked syntactically).
        //
        // `visible` is referenced twice, so it is materialised once. The LEFT
        // JOIN from a one-row relation keeps `total_themes` on an empty page.
        let sql = viewer.splice(
            "WITH counts AS ( \
                 SELECT c.theme_id, COUNT(*)::int8 AS member_count \
                 FROM claims c \
                 WHERE c.theme_id IS NOT NULL \
                   AND c.is_current \
                   /* {VISIBILITY:c} */ \
                 GROUP BY c.theme_id \
             ), \
             visible AS ( \
                 SELECT t.id, left(t.label, 200) AS label, k.member_count \
                 FROM counts k \
                 JOIN claim_themes t ON t.id = k.theme_id \
             ), \
             page AS ( \
                 SELECT id, label, member_count \
                 FROM visible \
                 WHERE $1::int8 IS NULL \
                    OR member_count < $1::int8 \
                    OR (member_count = $1::int8 AND id > $2::uuid) \
                 ORDER BY member_count DESC, id ASC \
                 LIMIT $3 \
             ) \
             SELECT (SELECT COUNT(*) FROM visible)::int8 AS total_themes, \
                    p.id, p.label, p.member_count \
             FROM (SELECT 1) AS one \
             LEFT JOIN page p ON TRUE \
             ORDER BY p.member_count DESC NULLS LAST, p.id ASC",
            4,
        );
        // One row past the cap tells "cut" from "exactly fit".
        let mut q = sqlx::query_as::<_, ThemeOverviewSqlRow>(&sql)
            .bind(after.map(|c| c.member_count))
            .bind(after.map(|c| c.id))
            .bind(limit + 1);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await.map_err(DbError::from)?;

        let total = rows.first().map_or(0, |r| r.total_themes);
        let mut themes: Vec<ThemeOverviewRow> = rows
            .into_iter()
            .filter_map(|r| match (r.id, r.label, r.member_count) {
                (Some(id), Some(label), Some(member_count)) => Some(ThemeOverviewRow {
                    id,
                    label,
                    member_count,
                }),
                // The empty-page sentinel of the LEFT JOIN.
                _ => None,
            })
            .collect();
        let cap = usize::try_from(limit).unwrap_or(usize::MAX);
        let next = if themes.len() > cap {
            themes.truncate(cap);
            themes.last().map(ThemeOverviewCursor::of)
        } else {
            None
        };
        Ok(ThemeOverviewPage {
            themes,
            total,
            next,
        })
    }

    /// Find themes with high intra-cluster variance (candidates for splitting).
    ///
    /// Everything is computed over the current, EMBEDDED members `viewer` can
    /// read (backlog 06f5c5b2): `claim_count`, the `min_claims` floor and both
    /// distances count the same set. A theme with no such member never
    /// appears. Embedded-only is deliberate: the stored count this replaces
    /// was written as a count of embedded members (`recompute_centroids`,
    /// `scripts/split_theme.py`), and a member with
    /// no embedding has no distance, so counting it would let a theme with a
    /// few far embedded members clear the floor that gates
    /// `scripts/maintain_themes.py`'s auto-split. This number can therefore be
    /// lower than `list_summaries`' `member_count`, which counts every current
    /// readable member. `c.is_current` is implied by `c.embedding IS NOT NULL`
    /// (migration 052's `chk_deprecated_no_embedding`) and is kept only to
    /// state the intent. The stored `claim_themes.claim_count` is neither
    /// filtered on nor returned: it is corpus-wide, so it disclosed the size
    /// of themes the caller cannot read, and it is stale besides (see
    /// [`ThemeSummaryRow`]).
    ///
    /// Both distances are measured against the theme's centroid, so a theme is
    /// listed only when `viewer` may be served that centroid (backlog
    /// 408e1f7a): it reads at least half of the theme's current members,
    /// migration 393's `public.epigraph_theme_centroid_servable` (see
    /// [`Self::find_similar_visible_themes_at_dim`]). Without it a caller that
    /// reads one public member of a theme of mostly private claims, and sets
    /// `min_claims` to 1, would be told that member's distance to a centroid
    /// that mostly encodes claims it cannot read. The test is in `HAVING`, so
    /// it runs once per theme that already passed the floor and the variance
    /// threshold, never per joined member.
    ///
    /// Fixed-arity statement, not a splice, as in
    /// [`Self::find_similar_visible_themes_at_dim`]: the definer takes the
    /// viewer's binds unconditionally (`$4` `bypass_bind()`, `$5`
    /// `group_bind()` or empty), so the in-query predicate is the static form
    /// of the same two binds. It admits exactly what the spliced fragment did:
    /// everything for a bypass or elevated viewer, public rows and the
    /// viewer's groups' rows for a scoped one.
    pub async fn find_split_candidates<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        variance_threshold: f64,
        min_claims: i64,
        limit: i64,
    ) -> Result<Vec<SplitCandidateRow>, DbError> {
        let rows = sqlx::query(
            "SELECT ct.id, ct.label, COUNT(*)::int8 AS claim_count, \
                    avg(ct.centroid <=> c.embedding)::float8 AS avg_distance, \
                    max(ct.centroid <=> c.embedding)::float8 AS max_distance \
             FROM claim_themes ct \
             JOIN claims c ON c.theme_id = ct.id AND c.is_current \
                          AND c.embedding IS NOT NULL \
             WHERE ct.centroid IS NOT NULL \
               AND ($4::bool OR c.visibility = 'public' \
                    OR c.owner_group_id = ANY($5::uuid[])) \
             GROUP BY ct.id, ct.label \
             HAVING COUNT(*) >= $1 \
                AND avg(ct.centroid <=> c.embedding) > $2 \
                AND public.epigraph_theme_centroid_servable(ct.id, $4::bool, $5::uuid[]) \
             ORDER BY avg(ct.centroid <=> c.embedding) DESC, ct.id ASC \
             LIMIT $3",
        )
        .bind(min_claims) // $1
        .bind(variance_threshold) // $2
        .bind(limit) // $3
        .bind(viewer.bypass_bind()) // $4
        .bind(viewer.group_bind().unwrap_or(&[])) // $5
        .fetch_all(executor)
        .await
        .map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| SplitCandidateRow {
                theme_id: row.get("id"),
                label: row.get("label"),
                claim_count: row.get("claim_count"),
                avg_distance: row.get("avg_distance"),
                max_distance: row.get("max_distance"),
            })
            .collect();
        Ok(results)
    }

    /// Find themes with many claims far from their centroid (new theme candidates).
    ///
    /// Counts and distances are over the embedded members `viewer` can read,
    /// and a theme is listed only when `viewer` may be served its centroid
    /// (backlog 408e1f7a; the half rule of
    /// [`Self::find_split_candidates`]): with `min_cluster_size` 1 the
    /// threshold would otherwise let a caller bisect its own claim's distance
    /// to a centroid made mostly of claims it cannot read. Fixed-arity, with
    /// the binds of [`Self::find_split_candidates`].
    pub async fn find_distant_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        distance_threshold: f64,
        min_cluster_size: i64,
        limit: i64,
    ) -> Result<Vec<DistantClaimsRow>, DbError> {
        let rows = sqlx::query(
            "SELECT ct.label, COUNT(*)::int8 AS n_distant, \
                    avg(ct.centroid <=> c.embedding)::float8 AS avg_dist \
             FROM claims c \
             JOIN claim_themes ct ON c.theme_id = ct.id \
             WHERE c.embedding IS NOT NULL \
               AND ct.centroid IS NOT NULL \
               AND (ct.centroid <=> c.embedding) > $1 \
               AND ($4::bool OR c.visibility = 'public' \
                    OR c.owner_group_id = ANY($5::uuid[])) \
             GROUP BY ct.id, ct.label \
             HAVING COUNT(*) >= $2 \
                AND public.epigraph_theme_centroid_servable(ct.id, $4::bool, $5::uuid[]) \
             ORDER BY COUNT(*) DESC \
             LIMIT $3",
        )
        .bind(distance_threshold) // $1
        .bind(min_cluster_size) // $2
        .bind(limit) // $3
        .bind(viewer.bypass_bind()) // $4
        .bind(viewer.group_bind().unwrap_or(&[])) // $5
        .fetch_all(executor)
        .await
        .map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| DistantClaimsRow {
                source_theme: row.get("label"),
                distant_claims: row.get("n_distant"),
                avg_distance: row.get("avg_dist"),
            })
            .collect();
        Ok(results)
    }

    /// Get claim IDs and embeddings for a theme (for client-side k-means).
    ///
    /// Returns embeddings as pgvector text format. The API handler converts
    /// to JSON arrays for the response.
    pub async fn get_theme_embeddings<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        theme_id: Uuid,
        limit: i64,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        let sql = viewer.splice(
            "SELECT id, embedding::text AS emb_str \
             FROM claims \
             WHERE theme_id = $1 AND embedding IS NOT NULL \
               /* {VISIBILITY:claims} */ \
             LIMIT $2",
            3,
        );
        let mut vq = sqlx::query(&sql).bind(theme_id).bind(limit);
        if let Some(g) = viewer.group_bind() {
            vq = vq.bind(g);
        }
        let rows = vq.fetch_all(executor).await.map_err(DbError::from)?;

        let results = rows
            .iter()
            .map(|row| {
                let id: Uuid = row.get("id");
                let emb: String = row.get("emb_str");
                (id, emb)
            })
            .collect();
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centroid_columns_validates_dim() {
        assert_eq!(
            centroid_columns_for_dim(1536),
            Some(("centroid", "embedding"))
        );
        assert_eq!(
            centroid_columns_for_dim(3072),
            Some(("centroid_3072", "embedding_3072"))
        );
        assert!(centroid_columns_for_dim(1024).is_none());
        assert!(centroid_columns_for_dim(0).is_none());
    }

    #[test]
    fn theme_overview_cursor_round_trips() {
        let id = Uuid::parse_str("6f1c0b2e-9d3a-4c55-a1b2-c3d4e5f60718").unwrap();
        let c = ThemeOverviewCursor {
            member_count: 41,
            id,
        };
        let token = c.encode();
        assert_eq!(token, "t1.41.6f1c0b2e9d3a4c55a1b2c3d4e5f60718");
        assert_eq!(ThemeOverviewCursor::decode(&token), Some(c));

        let big = ThemeOverviewCursor {
            member_count: i64::MAX,
            id: Uuid::max(),
        };
        assert_eq!(ThemeOverviewCursor::decode(&big.encode()), Some(big));
    }

    #[test]
    fn theme_overview_cursor_refuses_anything_it_did_not_encode() {
        let hex = "6f1c0b2e9d3a4c55a1b2c3d4e5f60718";
        for bad in [
            String::new(),
            "garbage".to_string(),
            // No prefix, and a LabelCursor's prefix.
            format!("41.{hex}"),
            format!("k1.41.{hex}"),
            format!("t2.41.{hex}"),
            // A count no listed theme can have.
            format!("t1.0.{hex}"),
            format!("t1.-3.{hex}"),
            format!("t1.+3.{hex}"),
            // Not a number, or past i64.
            format!("t1.abc.{hex}"),
            format!("t1..{hex}"),
            format!("t1.99999999999999999999.{hex}"),
            // Bad or missing uuid, extra segments.
            "t1.3.".to_string(),
            "t1.3".to_string(),
            "t1.3.not-a-uuid".to_string(),
            format!("t1.3.{hex}.4"),
            format!("t1.3.{hex}x"),
        ] {
            assert_eq!(ThemeOverviewCursor::decode(&bad), None, "{bad:?}");
        }
    }
}
