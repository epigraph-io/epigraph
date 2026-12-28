//! Frame of discernment repository
//!
//! CRUD operations for DS frames and claim-frame assignments.

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use std::collections::HashMap;
use tracing::{instrument, warn};
use uuid::Uuid;

/// A row from the frames table.
///
/// `properties` is a JSONB bag for per-frame epistemic overrides — see
/// `migrations/044_frames_properties.sql`. Conventional keys:
///   * `intra_evidence_locality_factor` (float) — locality-discount
///     multiplier for this frame; overrides `calibration.toml`'s global
///     default when set.
///   * `evidence_type_weights` (object) — per-frame override map for
///     evidence-type weights (Phase 4 of issue #197). Keys are
///     evidence-type strings (lowercased on read), values are floats
///     in `[0.0, 1.0]`. Patches the global `calibration.toml`
///     `[evidence_type_weights]` table at combine time for this frame
///     only. See `get_per_frame_evidence_type_weights` /
///     `set_evidence_type_weight`.
#[derive(Debug, Clone, FromRow)]
pub struct FrameRow {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub hypotheses: Vec<String>,
    pub parent_frame_id: Option<Uuid>,
    pub is_refinable: bool,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub properties: serde_json::Value,
}

/// A row from the claim_frames junction table
#[derive(Debug, Clone, FromRow)]
pub struct ClaimFrameRow {
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    pub hypothesis_index: Option<i32>,
}

/// Repository for Frame operations
pub struct FrameRepository;

impl FrameRepository {
    /// Create a new frame of discernment
    ///
    /// # Errors
    /// Returns `DbError::DuplicateKey` if a frame with the same name exists.
    /// Returns `DbError::QueryFailed` if the database query fails.
    // A document names its axis frames: no name or description in the span.
    #[instrument(skip(executor, name, description, hypotheses))]
    pub async fn create<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        name: &str,
        description: Option<&str>,
        hypotheses: &[String],
    ) -> Result<FrameRow, DbError> {
        let row: FrameRow = sqlx::query_as(
            r#"
            INSERT INTO frames (name, description, hypotheses, visibility, owner_group_id)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
            "#,
        )
        .bind(name)
        .bind(description)
        .bind(hypotheses)
        // Tenancy declaration (PR-16): a frame is a shared hypothesis space
        // that Dempster-Shafer mass functions from every group hang off. Giving
        // it an owner group would make cross-group belief combination
        // unreadable for no gain. See `TenancyDecl::instance_wide`.
        .bind(epigraph_core::TenancyDecl::instance_wide().visibility_bind())
        .bind(epigraph_core::TenancyDecl::instance_wide().owner_group_bind())
        .fetch_one(executor)
        .await?;

        Ok(row)
    }

    /// Get a frame by ID
    ///
    /// The belief fold reads its frame here. An unset `is_refinable` (the
    /// column is nullable) reads as the column's default, `true`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn get_by_id<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<FrameRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT id, name, description, hypotheses, parent_frame_id, COALESCE(is_refinable, true) AS is_refinable, version, created_at, properties
            FROM frames
            WHERE id = $1
              /* {VISIBILITY:frames} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, FrameRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row: Option<FrameRow> = q.fetch_optional(executor).await?;

        Ok(row)
    }

    /// Get a frame by name
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, name))]
    pub async fn get_by_name<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        name: &str,
    ) -> Result<Option<FrameRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
            FROM frames
            WHERE name = $1
              /* {VISIBILITY:frames} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, FrameRow>(&sql).bind(name);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row: Option<FrameRow> = q.fetch_optional(executor).await?;

        Ok(row)
    }

    /// The id of the frame called `name`, if `viewer` may read it.
    ///
    /// Reads the id alone, so a row whose nullable columns (`is_refinable`)
    /// [`FrameRow`] cannot decode still resolves.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn id_by_name<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        name: &str,
    ) -> Result<Option<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT id FROM frames WHERE name = $1 /* {VISIBILITY:frames} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(name);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// List frames with pagination
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<FrameRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
            FROM frames
            WHERE true /* {VISIBILITY:frames} */
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, FrameRow>(&sql).bind(limit).bind(offset);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<FrameRow> = q.fetch_all(executor).await?;

        Ok(rows)
    }

    /// Get all claims assigned to a frame
    ///
    /// Returns claim IDs and their optional hypothesis index within the frame.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn get_claims_in_frame<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        frame_id: Uuid,
    ) -> Result<Vec<ClaimFrameRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT claim_id, frame_id, hypothesis_index
            FROM claim_frames
            WHERE frame_id = $1
              /* {VISIBILITY:claim_frames} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, ClaimFrameRow>(&sql).bind(frame_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<ClaimFrameRow> = q.fetch_all(executor).await?;

        Ok(rows)
    }

    /// Assign a claim to a frame with an optional hypothesis index
    ///
    /// Uses ON CONFLICT to update the hypothesis_index if the assignment exists.
    ///
    /// # The executor is generic, and that is what makes this table writable
    ///
    /// `claim_frames` is in migration 062's tier-A array and carries 077's strict
    /// `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))`, with no
    /// orphan `*_privacy` policy anywhere to fall back on — so this INSERT is
    /// refused with `42501` on an unstamped application session, in production as
    /// well as on a clean migrate. MEASURED: `submit_ds_evidence` returned
    /// `new row violates row-level security policy for table "claim_frames"` on
    /// both schema configurations. Only a connection stamped by
    /// `ScopedPool::begin_as` can satisfy that check, and it hands back a
    /// transaction rather than a pool. `&PgPool` and `&mut PgConnection` both
    /// satisfy [`sqlx::PgExecutor`], so every existing pool-taking caller compiles
    /// unchanged. Same change and same reasoning as
    /// [`crate::repos::ReasoningTraceRepository::create`].
    ///
    /// The row's `(visibility, owner_group_id)` is inherited from the CLAIM by
    /// migration 074's BEFORE-row trigger and re-stamped by 070 arm (c), so the
    /// group the session must be able to write is the claim's, not the caller's.
    ///
    /// # A non-owner on a public claim (migration 114)
    ///
    /// The assignment is a PER-CLAIM aggregate (primary key `(claim_id,
    /// frame_id)`), so it stays owned by the claim's group even when a non-owner
    /// creates it — a row owned by whoever attached first would take the frame
    /// assignment of the claim out of its owner's hands. When the session is not
    /// privileged, can read the claim, the claim is public and its owner is not
    /// writable ([`crate::repos::foreign_attach`]), the SAME statement calls
    /// `epigraph_foreign_claim_frame` instead of inserting: it creates the
    /// claim-owned row if none exists, never changes an existing one (a
    /// differing `hypothesis_index` is kept as the owner set it), and writes a
    /// `claims.foreign_aggregate_write` audit event. In every other case the
    /// INSERT below runs exactly as before.
    ///
    /// # `None` keeps the stored index
    ///
    /// `hypothesis_index = None` states no index. On an existing assignment it
    /// leaves the stored one as it is; only `Some(i)` changes it. A first
    /// assignment with `None` stores no index.
    ///
    /// Returns the index the assignment holds after the call, which can differ
    /// from the one passed: kept for `None`, or kept as the owner set it for a
    /// non-owner.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn assign_claim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        claim_id: Uuid,
        frame_id: Uuid,
        hypothesis_index: Option<i32>,
    ) -> Result<Option<i32>, DbError> {
        let sql = format!(
            r#"
            WITH acc AS (SELECT {foreign} AS foreign_public),
            own AS (
                INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index)
                SELECT $1, $2, $3 FROM acc WHERE NOT acc.foreign_public
                ON CONFLICT (claim_id, frame_id) DO UPDATE
                SET hypothesis_index = COALESCE(EXCLUDED.hypothesis_index,
                                                claim_frames.hypothesis_index)
                RETURNING hypothesis_index
            )
            SELECT CASE WHEN acc.foreign_public
                        THEN public.epigraph_foreign_claim_frame($1, $2, $3)
                        ELSE (SELECT own.hypothesis_index FROM own)
                   END
              FROM acc
            "#,
            foreign = crate::repos::foreign_attach::foreign_public_claim("$1"),
        );
        let stored: Option<i32> = sqlx::query_scalar(&sql)
            .bind(claim_id)
            .bind(frame_id)
            .bind(hypothesis_index)
            .fetch_one(executor)
            .await?;

        Ok(stored)
    }

    /// Create a refinement of an existing frame
    ///
    /// The parent frame must have `is_refinable = true`. The new frame's
    /// `parent_frame_id` points back to the parent.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, hypotheses))]
    pub async fn create_refinement<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        parent_frame_id: Uuid,
        name: &str,
        description: Option<&str>,
        hypotheses: &[String],
    ) -> Result<FrameRow, DbError> {
        let row: FrameRow = sqlx::query_as(
            r#"
            INSERT INTO frames (name, description, hypotheses, parent_frame_id,
                                visibility, owner_group_id)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
            "#,
        )
        .bind(name)
        .bind(description)
        .bind(hypotheses)
        .bind(parent_frame_id)
        // Tenancy declaration (PR-16). `parent_frame_id` is bound, but 074
        // gives `frames` the ROOT trigger, not the derived one -- there is no
        // frame-to-frame inheritance arm, deliberately: a refinement is a
        // narrower hypothesis space, not a child row of its parent's content.
        // So this declares, exactly as `create` above does.
        .bind(epigraph_core::TenancyDecl::instance_wide().visibility_bind())
        .bind(epigraph_core::TenancyDecl::instance_wide().owner_group_bind())
        .fetch_one(executor)
        .await?;

        Ok(row)
    }

    /// List child frames (direct refinements) of a frame
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn get_children<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        frame_id: Uuid,
    ) -> Result<Vec<FrameRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
            FROM frames
            WHERE parent_frame_id = $1
              /* {VISIBILITY:frames} */
            ORDER BY created_at ASC
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, FrameRow>(&sql).bind(frame_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<FrameRow> = q.fetch_all(executor).await?;

        Ok(rows)
    }

    /// Walk up the parent chain from a frame to the root
    ///
    /// Returns frames from the given frame up to (and including) the root.
    /// Uses a recursive CTE to traverse the hierarchy.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn get_ancestry<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        frame_id: Uuid,
    ) -> Result<Vec<FrameRow>, DbError> {
        // RECURSIVE CTE: BOTH the anchor and the recursive term are marked. A
        // marker on the anchor alone lets an invisible ancestor re-enter the
        // walk through the recursive arm and be returned in full.
        let sql = viewer.splice(
            r#"
            WITH RECURSIVE ancestry AS (
                SELECT id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
                FROM frames
                WHERE id = $1
                  /* {VISIBILITY:frames} */
                UNION ALL
                SELECT f.id, f.name, f.description, f.hypotheses, f.parent_frame_id, f.is_refinable, f.version, f.created_at, f.properties
                FROM frames f
                JOIN ancestry a ON f.id = a.parent_frame_id
                WHERE true /* {VISIBILITY:f} */
            )
            SELECT id, name, description, hypotheses, parent_frame_id, is_refinable, version, created_at, properties
            FROM ancestry
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, FrameRow>(&sql).bind(frame_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<FrameRow> = q.fetch_all(executor).await?;

        Ok(rows)
    }

    /// Get the hypothesis_index for a claim within a frame
    ///
    /// Returns the claim-frame assignment row if the claim is assigned to the frame.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn get_claim_assignment<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
        frame_id: Uuid,
    ) -> Result<Option<ClaimFrameRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT claim_id, frame_id, hypothesis_index
            FROM claim_frames
            WHERE claim_id = $1 AND frame_id = $2
              /* {VISIBILITY:claim_frames} */
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, ClaimFrameRow>(&sql)
            .bind(claim_id)
            .bind(frame_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row: Option<ClaimFrameRow> = q.fetch_optional(executor).await?;

        Ok(row)
    }

    /// [`Self::get_claim_assignment`] for many `(claim, frame)` pairs in one
    /// statement. A pair with no assignment the viewer can see has no row.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, pairs))]
    pub async fn get_claim_assignments<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        pairs: &[(Uuid, Uuid)],
    ) -> Result<Vec<ClaimFrameRow>, DbError> {
        if pairs.is_empty() {
            return Ok(Vec::new());
        }
        let (claims, frames): (Vec<Uuid>, Vec<Uuid>) = pairs.iter().copied().unzip();
        let sql = viewer.splice(
            r#"
            SELECT claim_id, frame_id, hypothesis_index
            FROM claim_frames
            WHERE (claim_id, frame_id) IN (SELECT * FROM unnest($1::uuid[], $2::uuid[]))
              /* {VISIBILITY:claim_frames} */
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, ClaimFrameRow>(&sql)
            .bind(claims)
            .bind(frames);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Count total frames
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn count<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            "SELECT COUNT(*) FROM frames WHERE true /* {VISIBILITY:frames} */",
            1,
        );
        let mut q = sqlx::query_as::<_, (i64,)>(&sql);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row: (i64,) = q.fetch_one(executor).await?;

        Ok(row.0)
    }

    /// Read the per-frame `intra_evidence_locality_factor` override, if any.
    ///
    /// Returns `Ok(None)` when:
    ///   * the frame row doesn't exist,
    ///   * `properties` does not contain the `intra_evidence_locality_factor`
    ///     key,
    ///   * the key's value isn't a number (i.e. the operator wrote
    ///     garbage — we treat that as "no override" rather than panic).
    ///
    /// Callers should fall back to the global default from
    /// `calibration.toml::evidence_locality.intra_evidence_locality_factor`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` only on actual DB failure. Missing
    /// rows / missing keys return `Ok(None)`, not an error — the consumer
    /// is expected to use a calibration default in that case.
    #[instrument(skip(executor))]
    #[allow(clippy::doc_markdown)]
    pub async fn get_intra_evidence_locality_factor<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        frame_id: Uuid,
    ) -> Result<Option<f64>, DbError> {
        // `properties->>'intra_evidence_locality_factor'` returns TEXT.
        // Casting to FLOAT8 inside the SQL would panic on malformed
        // values; safer to fetch the TEXT and parse in Rust so the worst
        // case is a benign None.
        let row: Option<(Option<String>,)> = sqlx::query_as(
            r#"
            -- VISIBILITY-EXEMPT: reads one calibration scalar out of
            -- `frames.properties` for the belief engine's own arithmetic. The
            -- value never reaches a response and the frame id is one the caller
            -- already holds; PR-16 revisits this with the write-side pass.
            SELECT properties->>'intra_evidence_locality_factor' FROM frames WHERE id = $1
            "#,
        )
        .bind(frame_id)
        .fetch_optional(executor)
        .await?;
        let Some((Some(raw),)) = row else {
            return Ok(None);
        };
        Ok(raw.parse::<f64>().ok())
    }

    /// The `frames.properties` key that holds the frame's belief-profile
    /// override object (`epigraph_engine::belief_profile::PROFILE_PROPERTY_KEY`).
    pub const BELIEF_PROFILE_KEY: &'static str = "belief_profile";

    /// Set a single key on `frames.properties`. Operator/admin use; the
    /// main intent is per-frame `intra_evidence_locality_factor` overrides.
    ///
    /// Uses `||` (JSONB merge) so existing keys are preserved.
    ///
    /// Refuses [`Self::BELIEF_PROFILE_KEY`]: that object is a merge patch over
    /// the engine's belief profile, and this layer cannot tell a valid one
    /// from one the read path would ignore. Write it through
    /// `epigraph_engine::belief_profile::set_frame_overrides`, which validates
    /// it first (backlog dc32b884).
    ///
    /// # Errors
    /// `DbError::InvalidData` for the belief-profile key,
    /// `DbError::NotFound` for a frame this session cannot read,
    /// `DbError::WriteRefused` for one it can read but not update (migration
    /// 117), `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, value))]
    pub async fn set_property(
        pool: &PgPool,
        frame_id: Uuid,
        key: &str,
        value: &serde_json::Value,
    ) -> Result<(), DbError> {
        if key == Self::BELIEF_PROFILE_KEY {
            return Err(DbError::InvalidData {
                reason: format!(
                    "`{key}` is a belief-profile override and must be validated before it is \
                     stored; write it with epigraph_engine::belief_profile::set_frame_overrides"
                ),
            });
        }
        Self::write_property(pool, frame_id, key, value).await
    }

    /// Store a belief-profile override object the CALLER HAS VALIDATED under
    /// [`Self::BELIEF_PROFILE_KEY`]. Do not call this directly: use
    /// `epigraph_engine::belief_profile::set_frame_overrides`, which runs the
    /// same check the read path applies and refuses an object it would
    /// ignore. It lives here only because the SQL must (the profile type is
    /// the engine's, and the engine depends on this crate, not the reverse).
    ///
    /// This function checks NOTHING about `overrides`: a direct caller can
    /// store an object the read path will ignore. It is hidden from the docs
    /// for that reason, and the `write_gate_lint` register row for
    /// `write_property` names it.
    ///
    /// # Errors
    /// As [`Self::set_property`], without the key refusal.
    ///
    /// Takes a connection, not a pool, so a caller can write the object in
    /// the same transaction as its other statements (the operator verb checks
    /// in that transaction that migration 404's trigger queued the frame's
    /// recompute).
    #[doc(hidden)]
    #[instrument(skip(conn, overrides))]
    pub async fn set_validated_belief_profile(
        conn: &mut sqlx::PgConnection,
        frame_id: Uuid,
        overrides: &serde_json::Value,
    ) -> Result<(), DbError> {
        Self::write_property(conn, frame_id, Self::BELIEF_PROFILE_KEY, overrides).await
    }

    /// The one `frames.properties` single-key write behind
    /// [`Self::set_property`] and [`Self::set_validated_belief_profile`].
    async fn write_property<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        frame_id: Uuid,
        key: &str,
        value: &serde_json::Value,
    ) -> Result<(), DbError> {
        // Checked: migration 117's owner-scoped UPDATE on `frames` matches no
        // row it refuses (a world frame is nobody's) and reports success.
        let counts: (i64, i64) = sqlx::query_as(
            r#"
            WITH seen AS (SELECT 1 FROM frames WHERE id = $1),
                 done AS (
                    UPDATE frames
                       SET properties = properties || jsonb_build_object($2::text, $3::jsonb)
                     WHERE id = $1
                    RETURNING 1)
            SELECT (SELECT count(*) FROM seen), (SELECT count(*) FROM done)
            "#,
        )
        .bind(frame_id)
        .bind(key)
        .bind(value)
        .fetch_one(executor)
        .await?;
        if counts == (0, 0) {
            return Err(DbError::NotFound {
                entity: "frame".to_string(),
                id: frame_id,
            });
        }
        super::require_all_changed("frame", frame_id, "update", counts)?;
        Ok(())
    }

    /// Read the per-frame `evidence_type_weights` override map, if any.
    /// Phase 4 of issue #197.
    ///
    /// Returns `Ok(None)` when:
    ///   * the frame row doesn't exist,
    ///   * `properties` does not contain the `evidence_type_weights` key,
    ///   * the key's value is not a JSON object (operator wrote garbage),
    ///   * the JSON object is empty after parsing (no usable entries).
    ///
    /// Object entries are parsed:
    ///   * key normalised to lowercase (matches
    ///     `CalibrationConfig::get_evidence_type_weight`),
    ///   * value coerced via `as_f64()`; non-numeric values are dropped
    ///     with a `warn!` log (operator misspelled the weight),
    ///   * values outside `[0.0, 1.0]` are dropped with a `warn!` log.
    ///     The `[0.0, 1.0]` clamp matches Shafer's reliability semantics
    ///     (a discount, not an amplification). This is the Phase 4 Q10
    ///     locked decision — operators wanting `reference > 1.0` for
    ///     textbook frames are out of scope; widen later if needed.
    ///
    /// Callers fall back to `CalibrationConfig::get_evidence_type_weight`
    /// when this returns `None` or when the returned map does not contain
    /// the BBA's evidence-type key.
    ///
    /// **Vocabulary warning**: this accessor does NOT warn on unknown
    /// keys (keys not in `calibration.evidence_type_weights` ∪ aliases ∪
    /// relationship-vocab). That warning happens at the call-site in
    /// `recompute_combined_belief`, which has the `CalibrationConfig`
    /// loaded — keeping the repo layer dependency-free of engine types.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` only on actual DB failure. Missing
    /// rows / missing keys / malformed JSON return `Ok(None)`, not an
    /// error — the consumer is expected to fall back to the global
    /// calibration in that case.
    #[instrument(skip(executor))]
    pub async fn get_per_frame_evidence_type_weights<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        frame_id: Uuid,
    ) -> Result<Option<HashMap<String, f64>>, DbError> {
        let row: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
            r#"
                -- VISIBILITY-EXEMPT: per-frame calibration weights consumed by
                -- the belief engine, not returned to a caller. Same reasoning
                -- as `get_intra_evidence_locality_factor`.
                SELECT properties->'evidence_type_weights' FROM frames WHERE id = $1
                "#,
        )
        .bind(frame_id)
        .fetch_optional(executor)
        .await?;
        let Some((Some(value),)) = row else {
            return Ok(None);
        };
        let serde_json::Value::Object(obj) = value else {
            warn!(
                %frame_id,
                "per-frame evidence_type_weights override is not a JSON object; ignoring"
            );
            return Ok(None);
        };
        let mut map: HashMap<String, f64> = HashMap::with_capacity(obj.len());
        for (raw_key, raw_val) in obj {
            let Some(w) = raw_val.as_f64() else {
                warn!(
                    %frame_id,
                    key = %raw_key,
                    "per-frame evidence_type_weights value is not numeric; dropping entry"
                );
                continue;
            };
            if !(0.0..=1.0).contains(&w) || !w.is_finite() {
                warn!(
                    %frame_id,
                    key = %raw_key,
                    value = %w,
                    "per-frame evidence_type_weights value out of [0.0, 1.0]; dropping entry"
                );
                continue;
            }
            map.insert(raw_key.to_lowercase(), w);
        }
        if map.is_empty() {
            return Ok(None);
        }
        Ok(Some(map))
    }

    /// Set a single per-frame evidence-type weight. Convenience wrapper
    /// over `set_property` for the common single-key write path.
    /// Phase 4 of issue #197.
    ///
    /// Reads the existing `evidence_type_weights` object (if any), merges
    /// the new key, writes back. The key is NOT normalised on write —
    /// readers normalise on read, so `"observation"` and `"OBSERVATION"`
    /// in the JSONB resolve to the same effective entry but the JSONB
    /// stores what the operator typed (an audit-trail consideration).
    ///
    /// Does NOT validate the evidence_type key against calibration;
    /// operators may pre-register weights for evidence types not yet in
    /// `calibration.toml`. Validation happens at read time via a warn-log
    /// at the helper call-site (Q8 locked: loose validation).
    ///
    /// Does NOT validate the weight against `[0.0, 1.0]`; range-check
    /// happens at read time in `get_per_frame_evidence_type_weights`,
    /// dropping out-of-range entries with a warn-log (Q10 locked).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` on actual DB failure.
    #[instrument(skip(pool))]
    pub async fn set_evidence_type_weight(
        pool: &PgPool,
        frame_id: Uuid,
        evidence_type: &str,
        weight: f64,
    ) -> Result<(), DbError> {
        // Read existing map (raw, NOT through the validating accessor — we
        // want to preserve any operator-written entries verbatim during
        // the merge, even ones the validator would drop on read).
        let row: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
            r#"
                -- VISIBILITY-EXEMPT: per-frame calibration weights consumed by
                -- the belief engine, not returned to a caller. Same reasoning
                -- as `get_intra_evidence_locality_factor`.
                SELECT properties->'evidence_type_weights' FROM frames WHERE id = $1
                "#,
        )
        .bind(frame_id)
        .fetch_optional(pool)
        .await?;
        let mut obj = match row {
            Some((Some(serde_json::Value::Object(map)),)) => map,
            _ => serde_json::Map::new(),
        };
        obj.insert(evidence_type.to_string(), serde_json::Value::from(weight));
        let merged = serde_json::Value::Object(obj);
        Self::set_property(pool, frame_id, "evidence_type_weights", &merged).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_row_has_expected_fields() {
        let _row = FrameRow {
            id: Uuid::new_v4(),
            name: "test_frame".to_string(),
            description: Some("A test frame".to_string()),
            hypotheses: vec!["h1".to_string(), "h2".to_string()],
            parent_frame_id: None,
            is_refinable: true,
            version: 1,
            created_at: Utc::now(),
            properties: serde_json::json!({}),
        };
    }

    #[test]
    fn claim_frame_row_has_expected_fields() {
        let _row = ClaimFrameRow {
            claim_id: Uuid::new_v4(),
            frame_id: Uuid::new_v4(),
            hypothesis_index: Some(0),
        };
    }
}
