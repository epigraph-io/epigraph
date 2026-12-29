//! `ClaimRepository`'s duplicate family: marking a claim a duplicate of its
//! canonical (`mark_duplicate*`), repairing and reversing the move of its BBAs
//! and edges onto the canonical, un-marking, the legacy identity backfill and
//! the duplicate readers, with the private helpers only they call. Helpers
//! shared with the supersede and consolidate paths (`canonical_chain`,
//! `lock_repoint_destination`, `REGENERATE_EDGE_FACTORS_SQL`) and the public
//! dedup row types stay in `mod.rs`.

use super::*;

impl ClaimRepository {
    /// The duplicates of a claim (the index view): for each of `canonicals`, every claim
    /// marked a duplicate of it, down a chain (a duplicate of a duplicate, to
    /// [`MAX_DUPLICATE_CHAIN_DEPTH`]), through IN-FORCE dedup identity edges
    /// only (`same_as` carrying `properties.dedup`; a plain `same_as`, or the
    /// retracted edge of an un-marked duplicate, is not followed). Only
    /// non-current claims are returned (a marked duplicate is retired).
    ///
    /// The walk looks one step past the bound: a duplicate found there is not
    /// returned, and [`MarkedDuplicates::chain_truncated`] says the chain went
    /// on, so a caller never takes a cut-off chain for a whole one.
    ///
    /// Filtered by `viewer` on every edge and claim it reads: a duplicate the
    /// viewer cannot read is not returned, so a caller that needs every
    /// duplicate must use a viewer that reads them all.
    ///
    /// Ordered by `(canonical, id)`; at most `cap + 1` rows, so a caller sees
    /// that more than `cap` exist.
    ///
    /// # Errors
    /// `DbError::InvalidData` for a negative cap; `DbError::QueryFailed`.
    pub async fn marked_duplicates_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        canonicals: &[Uuid],
        cap: i64,
    ) -> Result<MarkedDuplicates, DbError> {
        if cap < 0 {
            return Err(DbError::InvalidData {
                reason: format!("a marked-duplicates read needs a non-negative cap, got {cap}"),
            });
        }
        if canonicals.is_empty() {
            return Ok(MarkedDuplicates::default());
        }
        // `walk` goes to depth $4 + 1; `hits` keeps what the viewer reads and
        // marks the rows past the bound; `kept` is the capped answer. The
        // final LEFT JOIN returns the flag even when nothing is kept.
        let sql = viewer.splice(
            r#"
            WITH RECURSIVE walk(canonical, dup, depth) AS (
                SELECT e.target_id, e.source_id, 1
                  FROM edges e
                 WHERE e.target_id = ANY($1) AND e.target_type = 'claim'
                   AND e.source_type = 'claim' AND e.relationship = $2
                   AND e.valid_to IS NULL AND e.properties ? $3
                   /* {EDGE_VISIBILITY:e} */
                UNION
                SELECT w.canonical, e.source_id, w.depth + 1
                  FROM walk w
                  JOIN edges e ON e.target_id = w.dup
                 WHERE e.target_type = 'claim' AND e.source_type = 'claim'
                   AND e.relationship = $2 AND e.valid_to IS NULL AND e.properties ? $3
                   AND w.depth <= $4
                   /* {EDGE_VISIBILITY:e} */
            ),
            hits AS (
                SELECT w.canonical, c.id, c.content,
                       COALESCE(c.labels, ARRAY[]::text[]) AS labels, c.created_at,
                       c.agent_id, k.agent_id AS canonical_agent_id,
                       c.owner_group_id, k.owner_group_id AS canonical_owner_group_id,
                       w.depth > $4 AS beyond
                  FROM walk w
                  JOIN claims c ON c.id = w.dup
                  JOIN claims k ON k.id = w.canonical
                 WHERE NOT COALESCE(c.is_current, true) AND c.id <> w.canonical
                   /* {VISIBILITY:c} */
                   /* {VISIBILITY:k} */
            ),
            kept AS (
                SELECT DISTINCT canonical, id, content, labels, created_at,
                       agent_id, canonical_agent_id, owner_group_id, canonical_owner_group_id
                  FROM hits
                 WHERE NOT beyond
                 ORDER BY canonical, id
                 LIMIT $5
            )
            SELECT EXISTS (SELECT 1 FROM hits WHERE beyond) AS chain_truncated,
                   kept.canonical, kept.id, kept.content, kept.labels, kept.created_at,
                   kept.agent_id, kept.canonical_agent_id,
                   kept.owner_group_id, kept.canonical_owner_group_id
              FROM (SELECT 1) AS one
              LEFT JOIN kept ON true
             ORDER BY kept.canonical, kept.id
            "#,
            6,
        );
        let mut q = sqlx::query_as::<_, MarkedDuplicateWalkRow>(&sql)
            .bind(canonicals)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY)
            .bind(MAX_DUPLICATE_CHAIN_DEPTH)
            .bind(cap.saturating_add(1));
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let walked = q.fetch_all(executor).await?;
        let chain_truncated = walked.first().is_some_and(|r| r.chain_truncated);
        let rows = walked
            .into_iter()
            .filter_map(|r| {
                Some(MarkedDuplicateRow {
                    canonical: r.canonical?,
                    id: r.id?,
                    content: r.content?,
                    labels: r.labels?,
                    created_at: r.created_at?,
                    agent_id: r.agent_id?,
                    canonical_agent_id: r.canonical_agent_id?,
                    owner_group_id: r.owner_group_id?,
                    canonical_owner_group_id: r.canonical_owner_group_id?,
                })
            })
            .collect();
        Ok(MarkedDuplicates {
            rows,
            chain_truncated,
        })
    }

    /// The in-force dedup identity edge out of `dup` (`same_as` carrying
    /// `properties.dedup`), with the claim it names, when the viewer can read
    /// it: which mark a claim currently carries, so a revert can tell the mark
    /// it made from a later one onto the same canonical.
    ///
    /// # Errors
    /// `DbError::QueryFailed`.
    pub async fn dedup_identity_edge_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        dup: Uuid,
    ) -> Result<Option<(Uuid, Uuid)>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT e.id, e.target_id
              FROM edges e
             WHERE e.source_id = $1 AND e.source_type = 'claim' AND e.target_type = 'claim'
               AND e.relationship = $2 AND e.valid_to IS NULL AND e.properties ? $3
               /* {EDGE_VISIBILITY:e} */
             ORDER BY e.created_at DESC, e.id
             LIMIT 1
            "#,
            4,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid)>(&sql)
            .bind(dup)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// Mark `dup` as a duplicate of `canonical` without creating a new claim.
    /// Sets `supersedes = canonical, is_current = false` on `dup` only.
    /// Refuses if `dup.supersedes` is already set, or if `dup` is already
    /// retired.
    ///
    /// Thin wrapper over [`ClaimRepository::mark_duplicate_with_repair`],
    /// discarding the repair report. Existing callers that do not need to run
    /// a downstream belief cascade keep the exact pre-cascade signature and
    /// behaviour.
    ///
    /// # Implementation Notes
    /// The UPDATE that sets `is_current = false` on the duplicate also sets
    /// `embedding = NULL` and `embedding_3072 = NULL` in the **same
    /// statement**, satisfying the CHECK constraint
    /// `chk_deprecated_no_embedding` (migration 052).  This constraint fires
    /// per-statement, so any split across two UPDATE statements would violate
    /// it between them.  Any future caller must preserve this single-statement
    /// invariant.  See also [`ClaimRepository::supersede`] which has the same
    /// requirement.
    #[instrument(skip(pool))]
    pub async fn mark_duplicate(
        pool: &PgPool,
        dup: ClaimId,
        canonical: ClaimId,
    ) -> Result<(), DbError> {
        Self::mark_duplicate_with_repair(pool, dup, canonical)
            .await
            .map(|_| ())
    }

    /// [`ClaimRepository::mark_duplicate`] plus in-transaction repair of the
    /// **derived-record layer**, returning what the caller must re-derive.
    ///
    /// # Why the edge migration alone corrupts belief
    /// Edge-factor BBAs are stored on the edge's **target** claim keyed on the
    /// edge's slot (`slot_kind = 'edge'`, `slot_id = edge_id`, migration 267;
    /// `auto_wire_ds_for_edge` → `store_in_slot(pool, target_id, ...)`). Before this function
    /// existed, dedup touched only `edges` and `claims`, which left two
    /// distinct classes of wreckage — both instances of the MemTX I2
    /// violation "retracting a belief leaves an orphaned derived record":
    ///
    /// * **Orphaned.** The three collision pre-deletes below remove edges
    ///   whose BBA rows survive: the edge slot has no FK to `edges` (it never
    ///   had: the slot used to be a `perspectives` row with none), so nothing
    ///   cascades. The phantom supporter keeps being combined forever.
    /// * **Stranded.** `UPDATE edges SET target_id = canonical` re-points an
    ///   edge while its BBA stays on `dup`, so `canonical` **under-counts**
    ///   that supporter permanently — and it can never self-heal, because
    ///   `MassFunctionRepository::exists_for_edge` is keyed on the edge
    ///   alone and ignores `claim_id`, so
    ///   `auto_wire_edge_if_epistemic` short-circuits on it forever.
    ///
    /// Both repairs run inside the same transaction as the edge mutation, so
    /// there is no window in which the graph is observably inconsistent.
    ///
    /// The returned [`DedupRepair`] carries the claims whose cached scalars
    /// are now stale and the edges whose BBAs must be re-derived from
    /// `canonical`'s interval instead of `dup`'s. Recombining those existing
    /// BBA rows would be a numeric no-op — their `masses` were frozen at wire
    /// time — so the caller-side cascade
    /// (`epigraph_engine::retraction_cascade`) invalidates and re-wires them.
    ///
    /// # Errors
    /// Same as [`ClaimRepository::mark_duplicate`].
    #[instrument(skip(pool))]
    pub async fn mark_duplicate_with_repair(
        pool: &PgPool,
        dup: ClaimId,
        canonical: ClaimId,
    ) -> Result<DedupRepair, DbError> {
        let mut conn = pool.acquire().await?;
        Self::mark_duplicate_with_repair_conn(&mut conn, dup, canonical).await
    }

    /// [`Self::mark_duplicate_with_repair`] on a connection the caller owns: the
    /// dedup's act ([`Self::mark_duplicate_act_conn`]) and its repair
    /// ([`Self::repair_marked_duplicate_conn`]) in ONE transaction.
    ///
    /// The pool-taking wrapper above delegates here, so there is one
    /// implementation. `begin()` below opens a real transaction when this
    /// connection is not already in one and a **SAVEPOINT** when it is, so the
    /// repair stays atomic in both shapes.
    ///
    /// A concrete `&mut PgConnection` rather than a generic `Acquire` for the
    /// reason recorded on [`Self::create_with_id_if_absent_conn`].
    ///
    /// # Migration 117: a PRIVILEGED session only
    ///
    /// The repair retracts and re-points edges and moves BBAs whoever owns
    /// them. Since 117 a non-privileged session's UPDATE of an edge it does not
    /// own matches no row, so on such a session this would retire the
    /// duplicate and silently leave most of the repair undone. It therefore
    /// refuses one outright. The semantic-duplicate sweep runs it on the
    /// maintenance connection; a request path runs the act on the caller's
    /// stamped transaction and the repair on the maintenance connection
    /// (`epigraph_engine::admin_cascade`).
    ///
    /// # Errors
    /// As [`Self::mark_duplicate_with_repair`], and `DbError::InvalidData` on a
    /// non-privileged session.
    pub async fn mark_duplicate_with_repair_conn(
        conn: &mut sqlx::PgConnection,
        dup: ClaimId,
        canonical: ClaimId,
    ) -> Result<DedupRepair, DbError> {
        Self::mark_duplicate_with_repair_attributed_conn(
            conn,
            None,
            dup,
            canonical,
            &DuplicateProvenance::unattributed(),
        )
        .await
    }

    /// [`Self::mark_duplicate_with_repair_conn`] with the caller's
    /// [`DuplicateProvenance`] on the identity edge the act writes, attested
    /// at INSERT by `key` (see [`Self::mark_duplicate_act_attributed_conn`]).
    ///
    /// # Errors
    /// As [`Self::mark_duplicate_with_repair_conn`].
    pub async fn mark_duplicate_with_repair_attributed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        dup: ClaimId,
        canonical: ClaimId,
        provenance: &DuplicateProvenance,
    ) -> Result<DedupRepair, DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "mark_duplicate_with_repair_conn (its repair re-points other writers' edges)",
        )
        .await?;
        let dup_uuid: Uuid = dup.into();
        let canon_uuid: Uuid = canonical.into();
        let mut tx = conn.begin().await?;
        mark_duplicate_act(&mut tx, key, dup_uuid, canon_uuid, provenance).await?;
        let repair = repair_marked_duplicate(&mut tx, dup_uuid, canon_uuid).await?;
        tx.commit().await?;
        Ok(repair)
    }

    /// The dedup's own act, and nothing else: mark `dup` a duplicate of
    /// `canonical` (`supersedes = canonical`, `is_current = false`, embeddings
    /// NULL, in one statement).
    ///
    /// The one row it writes is the duplicate, which the caller must be able to
    /// write, so it runs on the CALLER's stamped transaction and the database
    /// decides write authority. Everything the old single transaction also did
    /// -- retracting colliding edges, re-pointing other writers' edges onto the
    /// canonical, moving their BBAs -- is the administrative cascade's
    /// ([`Self::repair_marked_duplicate_conn`], migration 117).
    ///
    /// It keeps one refusal of that repair, because the repair runs with
    /// administrative authority and must not carry a content decision the
    /// caller could not make itself: a duplicate bound to `binary_truth` at a
    /// non-zero index (FALSE) does not hand that binding to a canonical the
    /// caller cannot write and that has none (FA07, review finding W2). The
    /// repair also skips such a copy; refusing here keeps the act and the
    /// repair from diverging when the caller can see the edge or the BBA (the
    /// repair pools the duplicate's own BBAs too) that would carry it.
    ///
    /// And it keeps 114's attach rule for the canonical (FA04: a non-owner may
    /// attach only to a PUBLIC claim). The repair moves the duplicate's
    /// edge-keyed BBAs and copies its frame bindings onto the canonical with
    /// administrative authority, and on a non-public canonical those rows take
    /// the canonical's owner: a session that may only READ that canonical would
    /// be writing into its group through the repair. So a non-privileged
    /// session may dedup onto a non-public canonical only when it writes that
    /// canonical. The refusal is unconditional (it does not ask whether there
    /// is anything to move), because the caller cannot see every edge the
    /// repair will move.
    ///
    /// # Errors
    /// `DbError::NotFound` for a missing canonical or duplicate;
    /// `DbError::Refused` (operator ruling R-55) of kind `Input` for
    /// `dup == canonical`, `State` for a duplicate already superseded or
    /// already retired or a canonical that is not current, and `Authority` for the FA04 and FA07
    /// refusals; `DbError::QueryFailed` for any refused statement.
    pub async fn mark_duplicate_act_conn(
        conn: &mut sqlx::PgConnection,
        dup: ClaimId,
        canonical: ClaimId,
    ) -> Result<(), DbError> {
        Self::mark_duplicate_act_attributed_conn(
            conn,
            None,
            dup,
            canonical,
            &DuplicateProvenance::unattributed(),
        )
        .await
        .map(|_| ())
    }

    /// [`Self::mark_duplicate_act_conn`] with the caller's
    /// [`DuplicateProvenance`]. Returns the `same_as` identity edge the act
    /// wrote, and whether the reason was withheld: with either claim sealed the
    /// act stands and the edge records that a reason was given, not its text.
    ///
    /// The identity edge is attested at INSERT by `key` (backlog `dae795f8`):
    /// the request transport's own key (the MCP server's, the API's), never
    /// the marking agent's; unsigned with `key = None`.
    ///
    /// # Errors
    /// As [`Self::mark_duplicate_act_conn`], and `DbError::InvalidData` if the
    /// stored edge cannot be attested.
    pub async fn mark_duplicate_act_attributed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        dup: ClaimId,
        canonical: ClaimId,
        provenance: &DuplicateProvenance,
    ) -> Result<MarkedDuplicate, DbError> {
        use sqlx::Acquire;
        let dup_uuid: Uuid = dup.into();
        let canon_uuid: Uuid = canonical.into();
        let mut tx = conn.begin().await?;
        let marked = mark_duplicate_act(&mut tx, key, dup_uuid, canon_uuid, provenance).await?;
        let foreign_private_canonical: bool = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
            SELECT NOT public.epigraph_session_is_privileged_writer()
               AND c.visibility::text <> 'public'
               AND NOT public.epigraph_session_writes_node(c.id, 'claim')
              FROM claims c WHERE c.id = $1"#,
        )
        .bind(canon_uuid)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(false);
        if foreign_private_canonical {
            // Authority: the session may read the canonical but not write it.
            return Err(DbError::Refused {
                kind: crate::RefusalKind::Authority,
                message: format!(
                    "FA04: canonical {canon_uuid} is not public and this session cannot write \
                     it; a dedup would move the duplicate's derived rows into its owner's \
                     group, and a non-owner may attach only to a PUBLIC claim; nothing was \
                     written"
                ),
            });
        }
        // The edge arm predicts the repair's incoming re-point, so it skips
        // every edge that re-point leaves on the duplicate (backlog 89a1d071
        // part 2): lineage in either spelling, a non-public duplicate's frozen
        // `executes`, a dedup identity edge, an agent's authorship, an
        // act-marked edge and the document ingest's own edges (K1, K2). It
        // still counts an edge the incoming collision guard will retract, and
        // the pooling arm counts every row, so it can still refuse where the
        // repair would carry nothing; it never admits what the repair carries.
        let frozen = non_public_frozen_relationships(&mut tx, dup_uuid).await?;
        let agent_authorship: Vec<String> = STEP_LINEAGE_AGENT_AUTHORSHIP_RELATIONSHIPS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let act_tools: Vec<String> = SUPERSEDE_ACT_TOOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let false_binding: bool = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
            SELECT NOT public.epigraph_session_is_privileged_writer()
               AND NOT public.epigraph_session_writes_node($2, 'claim')
               AND EXISTS (
                   SELECT 1 FROM claim_frames cf
                     JOIN frames f ON f.id = cf.frame_id AND f.name = 'binary_truth'
                    WHERE cf.claim_id = $1
                      AND cf.hypothesis_index IS DISTINCT FROM 0
                      AND NOT EXISTS (SELECT 1 FROM claim_frames c2
                                       WHERE c2.claim_id = $2 AND c2.frame_id = cf.frame_id))
               AND (EXISTS (
                   SELECT 1 FROM edges e
                    WHERE e.target_id = $1 AND e.target_type = 'claim'
                      AND lower(e.relationship) <> 'supersedes' AND e.valid_to IS NULL
                      AND NOT (e.source_type = 'claim' AND e.source_id = $2)
                      AND NOT (e.relationship = ANY($3))
                      AND NOT (e.relationship = 'same_as' AND e.properties ? 'dedup')
                      AND NOT (e.source_type = 'agent' AND e.relationship = ANY($4))
                      AND NOT COALESCE(e.properties->>$6 = ANY($5), false)
                      AND NOT (e.properties ? $7 OR e.labels @> ARRAY[$8]::text[]))
                 -- The repair's pooling (part 3) copies the frame bindings too.
                 OR EXISTS (SELECT 1 FROM mass_functions m WHERE m.claim_id = $1))"#,
        )
        .bind(dup_uuid)
        .bind(canon_uuid)
        .bind(&frozen)
        .bind(&agent_authorship)
        .bind(&act_tools)
        .bind(SUPERSEDE_ACT_PROPERTY)
        .bind(INGEST_WRITTEN_FROZEN)
        .bind(INGEST_WRITTEN_FROZEN_LABEL)
        .fetch_one(&mut *tx)
        .await?;
        if false_binding {
            // Authority: binding the canonical is its writer's to do, not this
            // session's.
            return Err(DbError::Refused {
                kind: crate::RefusalKind::Authority,
                message: format!(
                    "FA07: duplicate {dup_uuid} is bound to binary_truth at a non-zero index, and \
                     canonical {canon_uuid} (which this session cannot write) has no binding: a \
                     dedup may not hand it one; nothing was written"
                ),
            });
        }
        tx.commit().await?;
        Ok(marked)
    }

    /// Lock every claim a batch of dedup acts is about to mark, and the
    /// canonical they are marked onto where the session can lock it, all in
    /// one id-ordered statement, and re-check under the lock that each source
    /// can still be marked (it is current and supersedes nothing) and that the
    /// canonical is still current. A caller that marks several duplicates in
    /// ONE transaction (`consolidate_claims(mode='identity')`) calls this on
    /// that transaction before its first act, so a source or canonical another
    /// writer changed after the caller's own checks refuses the whole batch
    /// with nothing marked, and the locks hold every row as checked until the
    /// commit (backlog 635dbfae). Id order, so two batches over overlapping
    /// claims queue rather than deadlock; two batches with swapped roles (each
    /// one's canonical is the other's source) queue too, and the second reads
    /// its canonical retired and refuses, rather than both committing a
    /// cycle with no current claim.
    ///
    /// The re-check asks what [`Self::mark_duplicate_act_conn`] asks of each
    /// duplicate (current, and superseding nothing), but of every source at
    /// once and before the first mark, so the refusal names a change made
    /// since the caller's checks.
    ///
    /// First the locks of all the acts that follow, in the one id order
    /// (`EdgeRepository::lock_claims_of_retirement_conn`: each duplicate `FOR UPDATE`,
    /// the claims of their links `FOR KEY SHARE`). Each act asks for its own again; the
    /// second would otherwise ask for a claim that sorts before the first duplicate,
    /// which this transaction holds by then. The re-check's own `FOR NO KEY UPDATE`
    /// adds the canonical: it conflicts with every retirement (an `UPDATE` of
    /// `supersedes` / `is_current`) and not with another writer's foreign-key insert
    /// that references the row.
    ///
    /// Runs on the CALLER's stamped transaction. Under row security a lock
    /// takes the UPDATE policy, so a row the session cannot write is missing
    /// from the result: a source is then refused as not found, exactly as the
    /// act's own lock would refuse it, while a canonical is left unlocked
    /// (a `claims:admin` caller may mark onto a canonical it can read but not
    /// write), and the act's own read of it still refuses one not current.
    ///
    /// # Errors
    /// `DbError::NotFound` for a source missing (or not writable) under the
    /// lock; `DbError::Refused` of kind `State` naming the first source, in id
    /// order, that is no longer current or now supersedes a claim, or the
    /// locked canonical when it is no longer current, or any of them that is
    /// waiting for review or was rejected; `DbError::QueryFailed` on a failed
    /// statement.
    pub async fn lock_dedup_sources_conn(
        conn: &mut sqlx::PgConnection,
        dups: &[Uuid],
        canonical: Uuid,
    ) -> Result<(), DbError> {
        let mut ordered = dups.to_vec();
        ordered.sort_unstable();
        ordered.dedup();
        let mut lock_ids = ordered.clone();
        lock_ids.push(canonical);
        crate::repos::edge::EdgeRepository::lock_claims_of_retirement_conn(
            &mut *conn, &ordered, canonical,
        )
        .await?;
        let rows: Vec<(Uuid, Option<Uuid>, bool)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this lock is part of the mutation it guards, not a disclosure to a caller.
            SELECT id, supersedes, COALESCE(is_current, true)
              FROM claims WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE"#,
        )
        .bind(&lock_ids)
        .fetch_all(&mut *conn)
        .await?;
        // The canonical, when this session could lock it: it may supersede a
        // claim (a revision), so only `is_current` is asked.
        if let Some((_, _, false)) = rows.iter().find(|(row, _, _)| *row == canonical) {
            return Err(DbError::Refused {
                kind: crate::RefusalKind::State,
                message: format!(
                    "mark_duplicate: canonical {canonical} is no longer current (changed since \
                     it was checked)"
                ),
            });
        }
        for id in &ordered {
            match rows.iter().find(|(row, _, _)| row == id) {
                None => {
                    return Err(DbError::NotFound {
                        entity: "Claim".into(),
                        id: *id,
                    })
                }
                // State: another writer marked or revised it since the checks.
                Some((_, Some(sup), _)) => {
                    return Err(DbError::Refused {
                        kind: crate::RefusalKind::State,
                        message: format!(
                            "mark_duplicate: claim {id} now supersedes {sup} (changed since it \
                             was checked); refusing to overwrite"
                        ),
                    })
                }
                // State: retired since the checks.
                Some((_, None, false)) => {
                    return Err(DbError::Refused {
                        kind: crate::RefusalKind::State,
                        message: format!(
                            "mark_duplicate: claim {id} is no longer current (changed since it \
                             was checked)"
                        ),
                    })
                }
                Some((_, None, true)) => {}
            }
        }
        // The canonical too: a candidate does not stand for committed claims.
        retire::refuse_uncommitted_claims(&mut *conn, &lock_ids).await
    }

    /// The dedup's repair, as the administrative cascade runs it after the
    /// caller's [`Self::mark_duplicate_act_conn`] committed: retract the
    /// duplicate's colliding edges and drop their BBAs, re-point every other
    /// edge onto the canonical, and move (or, on a key collision, drop) the
    /// BBAs of the edges that now target it. Returns what the belief cascade
    /// must re-derive.
    ///
    /// Re-verifies the committed act first (`dup` supersedes `canonical` and
    /// is retired), so it acts only on a dedup that happened, and it is
    /// idempotent: a second run finds nothing left on `dup` to move. That makes
    /// it the replay of a deferred cascade too.
    ///
    /// # Errors
    /// `DbError::InvalidData` on a non-privileged session, or when `dup` is
    /// not a retired duplicate of `canonical`; `DbError::QueryFailed` on any
    /// failed statement.
    pub async fn repair_marked_duplicate_conn(
        conn: &mut sqlx::PgConnection,
        dup: ClaimId,
        canonical: ClaimId,
    ) -> Result<DedupRepair, DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "repair_marked_duplicate_conn (it re-points other writers' edges)",
        )
        .await?;
        let dup_uuid: Uuid = dup.into();
        let canon_uuid: Uuid = canonical.into();
        let mut tx = conn.begin().await?;
        // The act has committed and its locks are gone: take them again in the one
        // order, the duplicate's row with them, before it is read for the check.
        crate::repos::edge::EdgeRepository::lock_claims_of_retirement_conn(
            &mut tx,
            &[dup_uuid],
            canon_uuid,
        )
        .await?;
        let recorded: Option<(Option<Uuid>, bool)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection; this read verifies the act the mutation follows.
            SELECT supersedes, COALESCE(is_current, true) FROM claims WHERE id = $1 FOR UPDATE"#,
        )
        .bind(dup_uuid)
        .fetch_optional(&mut *tx)
        .await?;
        match recorded {
            Some((Some(sup), false)) if sup == canon_uuid => {}
            _ => {
                return Err(DbError::InvalidData {
                    reason: format!(
                        "claim {dup_uuid} is not a retired duplicate of {canon_uuid}; refusing to \
                         repair its edges"
                    ),
                })
            }
        }
        let repair = repair_marked_duplicate(&mut tx, dup_uuid, canon_uuid).await?;
        tx.commit().await?;
        Ok(repair)
    }

    /// Backfill the `same_as` identity edge of every duplicate the legacy
    /// raw-SQL `fuzzy_dedup_claims` marked (backlog d5781a48). Dry run unless
    /// `apply`; an operator runs it (`epigraph-cli backfill_dedup_identity_edges`).
    ///
    /// Before 2026-10 that script retired a duplicate with its own
    /// `UPDATE claims` and wrote no identity edge, so no reader of the dedup
    /// identity ([`Self::marked_duplicates_of`], the un-mark)
    /// sees the mark. Selected, and nothing else: a claim carrying the
    /// `deduped` label with `properties.deduped_by =`
    /// [`LEGACY_FUZZY_DEDUP_TOOL`], retired (`is_current = false`), whose
    /// `supersedes` is still the `properties.deduped_into` the mark wrote, and
    /// that has no in-force identity edge to it. A consolidation source or a
    /// supersession (no marker), a soft-marked duplicate still current, a mark
    /// whose claim was since re-pointed elsewhere, and a dedup act's mark (it
    /// has its edge) are all left alone, and a second run finds nothing.
    ///
    /// The edge carries [`DuplicateProvenance`] under
    /// [`DUPLICATE_IDENTITY_PROPERTY`] with the legacy tool, the
    /// [`LEGACY_IDENTITY_BACKFILL_RUN_TAG`], the mark's own `deduped_at` as
    /// `marked_at` and a `backfilled_at`; no `marked_by`, which the legacy mark
    /// never recorded. The legacy `deduped_at` is Postgres timestamp text
    /// (`now()::text`); `marked_at` is re-encoded as the act writes it
    /// (`to_jsonb` of the `timestamptz`), and left out when the text is not
    /// timestamp-shaped, so a stray non-timestamp value does not abort the
    /// run's single transaction. Like the act's edge it is written after the
    /// retirement, so `edges_auto_factor` mints no factor for it.
    ///
    /// Once its edge is written the mark is an ordinary dedup record
    /// (operator ruling R-7): the administrative un-mark makes the duplicate
    /// current again and retracts the edge. The legacy script kept no repair
    /// record, so that un-mark has nothing to put back (it reports
    /// `legacy_mark`); a legacy mark this selection does not reach is refused
    /// with the reason ([`ClaimRepository::unmark_duplicate_act_conn`]).
    ///
    /// # Errors
    /// `DbError::InvalidData` on a non-privileged session (the selection is
    /// corpus-wide, and row security would hide most of it);
    /// `DbError::QueryFailed` on a failed statement.
    pub async fn backfill_legacy_dedup_identity_edges_conn(
        conn: &mut sqlx::PgConnection,
        apply: bool,
    ) -> Result<LegacyIdentityBackfill, DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "backfill_legacy_dedup_identity_edges_conn (it selects and writes across every owner)",
        )
        .await?;
        let mut tx = conn.begin().await?;
        let select_sql = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection; the selection is a corpus-wide maintenance backfill.
             SELECT c.id, c.supersedes FROM claims c
              WHERE c.properties->>'deduped_by' = $1
                AND {LEGACY_MARK_RECONSTRUCTABLE_SQL}
                AND NOT EXISTS (
                    SELECT 1 FROM edges e
                     WHERE e.source_id = c.id AND e.source_type = 'claim'
                       AND e.target_id = c.supersedes AND e.target_type = 'claim'
                       AND e.relationship = $2 AND e.valid_to IS NULL
                       AND e.properties ? $3)
              ORDER BY c.id
              FOR UPDATE OF c"#
        );
        let selected: Vec<(Uuid, Uuid)> = sqlx::query_as(&select_sql)
            .bind(LEGACY_FUZZY_DEDUP_TOOL)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY)
            .fetch_all(&mut *tx)
            .await?;
        let mut out = LegacyIdentityBackfill {
            applied: apply,
            duplicates: selected
                .iter()
                .map(|(duplicate, canonical)| LegacyDuplicate {
                    duplicate: *duplicate,
                    canonical: *canonical,
                    identity_edge: None,
                })
                .collect(),
            inserted: 0,
        };
        if !apply || selected.is_empty() {
            tx.rollback().await?;
            return Ok(out);
        }
        let provenance = DuplicateProvenance::new(LEGACY_FUZZY_DEDUP_TOOL, "legacy_fuzzy_dedup")
            .run_tag(LEGACY_IDENTITY_BACKFILL_RUN_TAG)
            .reason(Some(
                "identity edge backfilled for a duplicate fuzzy_dedup_claims retired by raw SQL \
                 before identity edges were recorded; no repair record exists for this mark",
            ));
        let provenance_json =
            serde_json::to_value(&provenance).map_err(|e| DbError::InvalidData {
                reason: format!("legacy identity backfill: provenance does not serialize: {e}"),
            })?;
        let duplicate_ids: Vec<Uuid> = selected.iter().map(|(d, _)| *d).collect();
        // Migration 369: this INSERT is the one write of `tx` that carries the
        // dedup identity key, declared for it alone (`tx` rolls the setting
        // back with everything else on an error).
        declare_dedup_identity(&mut tx, true).await?;
        let written: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties)
             SELECT c.id, 'claim', c.supersedes, 'claim', $2,
                    jsonb_build_object($3::text,
                        $4::jsonb
                        || jsonb_strip_nulls(jsonb_build_object(
                               'marked_at', CASE WHEN c.properties->>'deduped_at'
                                   ~ '^\s*\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?\s*(Z|[+-]\d{2}(:?\d{2})?)?\s*$'
                                   THEN to_jsonb((c.properties->>'deduped_at')::timestamptz)
                                   END,
                               'backfilled_at', now())))
               FROM claims c WHERE c.id = ANY($1)
             RETURNING source_id, id"#,
        )
        .bind(&duplicate_ids)
        .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
        .bind(DUPLICATE_IDENTITY_PROPERTY)
        .bind(&provenance_json)
        .fetch_all(&mut *tx)
        .await?;
        declare_dedup_identity(&mut tx, false).await?;
        tx.commit().await?;
        for d in &mut out.duplicates {
            d.identity_edge = written
                .iter()
                .find(|(dup, _)| *dup == d.duplicate)
                .map(|(_, edge)| *edge);
        }
        out.inserted = written.len() as u64;
        Ok(out)
    }

    /// The un-mark's own act, on the CALLER's stamped transaction: `dup` is
    /// current again (`is_current = true`, `supersedes = NULL`) and the act's
    /// `same_as` identity edge is retracted. The database decides write
    /// authority over both rows.
    ///
    /// Only a duplicate a dedup act marked can be un-marked: one with an
    /// in-force identity edge to the claim its `supersedes` names (a legacy
    /// `fuzzy_dedup_claims` mark has one once the backfill wrote it, and is
    /// then an ordinary record, `legacy_backfill`). A claim retired some other
    /// way (a consolidation source, a supersession) is refused, because there
    /// is no record of which rows a reversal would have to put back; so is a
    /// legacy mark without its edge, saying whether the backfill can still
    /// reconstruct it or why it cannot.
    ///
    /// A canonical superseded or consolidated since the mark is followed to
    /// its current replacement ([`Self::unmark_chain_conn`]), and the
    /// reversal restores the duplicate against that one; a canonical that
    /// was itself marked a duplicate is refused (un-mark it first).
    ///
    /// The embeddings stay NULL: the caller re-embeds after commit
    /// (best-effort, as every write path does), and the job migration 480's
    /// trigger queued in this transaction carries it out if that is lost.
    ///
    /// # Errors
    /// `DbError::NotFound` for a missing claim; `DbError::QueryFailed` for a
    /// claim that is not a marked duplicate or a refused statement.
    pub async fn unmark_duplicate_act_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        dup: ClaimId,
    ) -> Result<UnmarkedDuplicate, DbError> {
        Self::unmark_duplicate_act_authorized_conn(conn, viewer, dup, None).await
    }

    /// [`Self::unmark_duplicate_act_conn`] for a request path that checked the
    /// caller's authority over every claim of the canonical's chain, read
    /// through the CALLER ([`Self::unmark_chain_conn`]): `authorized_chain` is
    /// that chain. An act whose own read (under `viewer`, on the request paths
    /// the maintenance connection's bypass viewer) resolves any other chain,
    /// or none, is refused with nothing written: the canonical was replaced
    /// again since the caller was checked. That refusal names no claim of the
    /// chain the act read, which the caller may not be able to read.
    ///
    /// # Errors
    /// As [`Self::unmark_duplicate_act_conn`].
    pub async fn unmark_duplicate_act_authorized_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        dup: ClaimId,
        authorized_chain: Option<&[Uuid]>,
    ) -> Result<UnmarkedDuplicate, DbError> {
        use sqlx::Acquire;
        let dup_uuid: Uuid = dup.into();
        let mut tx = conn.begin().await?;
        lock_rows_of_the_mark(&mut tx, viewer, dup_uuid).await?;
        // Every read below is filtered by the viewer, like the writes: a claim
        // or edge it cannot read is "not marked", never an existence oracle.
        let sql = viewer.splice(
            "SELECT c.supersedes, COALESCE(c.is_current, true) FROM claims c \
              WHERE c.id = $1 /* {VISIBILITY:c} */ FOR UPDATE",
            2,
        );
        let mut q = sqlx::query_as::<_, (Option<Uuid>, bool)>(&sql).bind(dup_uuid);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row = q.fetch_optional(&mut *tx).await?;
        let Some((supersedes, current)) = row else {
            return Err(DbError::NotFound {
                entity: "Claim".into(),
                id: dup_uuid,
            });
        };
        let not_marked = |kind: crate::RefusalKind, why: &str| DbError::Refused {
            kind,
            message: format!("unmark_duplicate: claim {dup_uuid} {why}; nothing was written"),
        };
        let canonical = match (supersedes, current) {
            (Some(c), false) => c,
            // State: the claim the caller reads is not a marked duplicate.
            _ => {
                return Err(not_marked(
                    crate::RefusalKind::State,
                    "is not a retired duplicate",
                ))
            }
        };
        let sql = viewer.splice(
            "SELECT e.id, \
                    COALESCE(e.properties->$4->>'tool' = $5 \
                             AND e.properties->$4->>'run_tag' = $6, false) \
               FROM edges e \
              WHERE e.source_id = $1 AND e.source_type = 'claim' \
                AND e.target_id = $2 AND e.target_type = 'claim' \
                AND e.relationship = $3 AND e.valid_to IS NULL AND e.properties ? $4 \
                /* {EDGE_VISIBILITY:e} */ \
              ORDER BY e.created_at DESC, e.id DESC LIMIT 1 FOR UPDATE",
            7,
        );
        let mut q = sqlx::query_as::<_, (Uuid, bool)>(&sql)
            .bind(dup_uuid)
            .bind(canonical)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY)
            .bind(LEGACY_FUZZY_DEDUP_TOOL)
            .bind(LEGACY_IDENTITY_BACKFILL_RUN_TAG);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let identity_edge = q.fetch_optional(&mut *tx).await?;
        // No identity edge is refused FIRST, with its reason (a legacy mark
        // says whether the backfill can still write it, operator ruling R-7),
        // before anything about the canonical: the missing edge is what blocks
        // this un-mark whatever became of the canonical since.
        let Some((identity_edge, legacy_backfill)) = identity_edge else {
            // State: the mark has no identity edge (read through the viewer, so
            // an unreadable edge is this same answer, never an oracle).
            return Err(not_marked(
                crate::RefusalKind::State,
                &no_identity_edge_refusal(&mut tx, viewer, dup_uuid).await?,
            ));
        };
        // A canonical superseded or consolidated since is followed to its
        // current replacement (operator ruling R-11); one that was itself
        // marked a duplicate is refused (un-mark it first).
        let chain = match (
            canonical_chain(&mut tx, viewer, canonical, ChainLock::ForShare).await?,
            authorized_chain,
        ) {
            (Ok(chain), None) => chain,
            // State: the canonical's chain cannot be followed (e.g. it was
            // itself marked a duplicate).
            (Err(why), None) => return Err(not_marked(crate::RefusalKind::State, &why)),
            (Ok(chain), Some(authorized)) if chain.as_slice() == authorized => chain,
            // Said without the claims this read found: under the maintenance
            // viewer they may include a replacement the caller cannot read.
            // State: the chain moved after authority was checked; a retry
            // re-checks it.
            (_, Some(_)) => {
                return Err(not_marked(
                    crate::RefusalKind::State,
                    "has a canonical that was replaced again since the caller's authority was \
                     checked (the chain the un-mark would follow is no longer the one checked); \
                     retry the un-mark",
                ))
            }
        };
        // Both writes carry the write predicate: on an application session the
        // viewer's writable groups, on the maintenance session (a bypass
        // viewer) nothing, as row security decides there too.
        // A legacy mark's restored claim also loses what the raw-SQL script
        // wrote to say it was deduplicated (operator ruling R-18): the
        // `deduped` label and every `deduped_*` property. `o` is the row as it
        // was, so the act returns what it stripped, for the audit row.
        // The residue fragments are shared with the strip of a current claim
        // (`strip_legacy_dedup_residue_conn`). What they report for a mark
        // that is not legacy is dropped below (`legacy_stripped` is `None`).
        // The typed retirement record is cleared with the flip (the same
        // columns as `RETIREMENT_RECORD_CLEAR_SQL`): the maintenance session
        // skips migration 398's guard, so nothing else would clear them.
        let claim_sql = viewer.splice_write(
            &format!(
                "UPDATE claims AS c SET supersedes = NULL, is_current = true, updated_at = NOW(), \
                        {RETIREMENT_RECORD_CLEAR_SQL}, \
                        labels = CASE WHEN $2 THEN {LEGACY_RESIDUE_LABELS_KEPT_SQL} \
                                      ELSE c.labels END, \
                        properties = CASE WHEN $2 THEN {LEGACY_RESIDUE_PROPERTIES_KEPT_SQL} \
                                     ELSE c.properties END \
                   FROM claims AS o \
                  WHERE c.id = $1 AND o.id = c.id /* {{WRITABLE:c}} */ \
                 RETURNING {LEGACY_RESIDUE_LABELS_STRIPPED_SQL}, \
                           {LEGACY_RESIDUE_PROPERTIES_STRIPPED_SQL}"
            ),
            3,
        );
        let mut q = sqlx::query_as::<_, (Vec<String>, serde_json::Value)>(&claim_sql)
            .bind(dup_uuid)
            .bind(legacy_backfill);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        let stripped = q.fetch_optional(&mut *tx).await?;
        let restored = u64::from(stripped.is_some());
        let legacy_stripped = stripped
            .filter(|_| legacy_backfill)
            .map(|(labels, properties)| {
                serde_json::json!({ "labels": labels, "properties": properties })
            });
        let edge_sql = viewer.splice_write(
            "UPDATE edges AS e SET valid_to = now() WHERE e.id = $1 /* {WRITABLE:e} */",
            2,
        );
        let mut q = sqlx::query(&edge_sql).bind(identity_edge);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        let retracted = q.execute(&mut *tx).await?.rows_affected();
        if restored != 1 || retracted != 1 {
            // Authority: both rows were read through the viewer; the session
            // may not write them.
            return Err(not_marked(
                crate::RefusalKind::Authority,
                "or its identity edge is not writable by this session",
            ));
        }
        tx.commit().await?;
        Ok(UnmarkedDuplicate {
            canonical,
            chain,
            identity_edge,
            legacy_backfill,
            legacy_stripped,
        })
    }

    /// Strip the legacy dedup residue (the `deduped` label and every
    /// `deduped_*` property) from each CURRENT claim of `ids` that still
    /// carries `properties.deduped_by =` [`LEGACY_FUZZY_DEDUP_TOOL`], with the
    /// same expressions the un-mark of a backfilled legacy mark strips with
    /// ([`LEGACY_RESIDUE_LABELS_KEPT_SQL`] and its siblings), and return what
    /// was removed from each, in id order (backlog cfc7ee0a).
    ///
    /// Metadata only: no other column is written (the `claims_updated_at`
    /// trigger still moves `updated_at`), and no belief or edge changes, so a
    /// reversal that puts the returned values back restores the label and
    /// property state exactly. A claim of `ids` that is retired, has a
    /// `supersedes`, or no longer carries the legacy `deduped_by` is skipped
    /// (absent from the result), and so is one the session may not write: the
    /// rows are locked and read through `viewer` first, and the write carries
    /// the write predicate. Which claims SHOULD be stripped (the residue
    /// classes) is the caller's decision, made under those row locks.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed statement; nothing is written then.
    pub async fn strip_legacy_dedup_residue_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        ids: &[Uuid],
    ) -> Result<Vec<StrippedLegacyResidue>, DbError> {
        use sqlx::Acquire;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = conn.begin().await?;
        let lock_sql = viewer.splice(
            "SELECT c.id FROM claims c \
              WHERE c.id = ANY($1) /* {VISIBILITY:c} */ \
              ORDER BY c.id FOR UPDATE",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&lock_sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let locked: Vec<Uuid> = q.fetch_all(&mut *tx).await?;
        let strip_sql = viewer.splice_write(
            &format!(
                "UPDATE claims AS c SET labels = {LEGACY_RESIDUE_LABELS_KEPT_SQL}, \
                        properties = {LEGACY_RESIDUE_PROPERTIES_KEPT_SQL} \
                   FROM claims AS o \
                  WHERE c.id = ANY($1) AND o.id = c.id \
                    AND COALESCE(c.is_current, true) AND c.supersedes IS NULL \
                    AND c.properties->>'deduped_by' = $2 /* {{WRITABLE:c}} */ \
                 RETURNING c.id, o.labels, \
                           {LEGACY_RESIDUE_LABELS_STRIPPED_SQL}, \
                           {LEGACY_RESIDUE_PROPERTIES_STRIPPED_SQL}"
            ),
            3,
        );
        let mut q =
            sqlx::query_as::<_, (Uuid, Option<Vec<String>>, Vec<String>, serde_json::Value)>(
                &strip_sql,
            )
            .bind(&locked)
            .bind(LEGACY_FUZZY_DEDUP_TOOL);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        let mut out: Vec<StrippedLegacyResidue> = q
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(
                |(claim, labels_before, labels, properties)| StrippedLegacyResidue {
                    claim,
                    labels_before,
                    labels,
                    properties,
                },
            )
            .collect();
        tx.commit().await?;
        out.sort_by_key(|r| r.claim);
        Ok(out)
    }

    /// What an un-mark of `dup`, marked a duplicate of `canonical`, restores
    /// it against, read through `viewer`, with the act's refusals in the
    /// act's order: `Err` with the reason when `dup` has no in-force dedup
    /// identity edge to `canonical` (a legacy `fuzzy_dedup_claims` mark says
    /// whether the backfill can still write it, operator ruling R-7), then
    /// the canonical chain's verdict: `Ok` with `canonical`, then each claim
    /// that replaced it in turn (supersession or consolidation), ending with
    /// the current one (`[canonical]` when it is current), or `Err` with the
    /// reason there is none (a claim of the chain was itself marked a
    /// duplicate, was deprecated, or has two replacements; operator ruling
    /// R-11). The request paths resolve it before the act, to check the
    /// caller's authority over every claim the reversal acts on, so they
    /// refuse with the act's own reason.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn unmark_chain_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        dup: Uuid,
        canonical: Uuid,
    ) -> Result<Result<Vec<Uuid>, String>, DbError> {
        let sql = viewer.splice(
            "SELECT e.id FROM edges e \
              WHERE e.source_id = $1 AND e.source_type = 'claim' \
                AND e.target_id = $2 AND e.target_type = 'claim' \
                AND e.relationship = $3 AND e.valid_to IS NULL AND e.properties ? $4 \
                /* {EDGE_VISIBILITY:e} */ \
              LIMIT 1",
            5,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(dup)
            .bind(canonical)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        if q.fetch_optional(&mut *conn).await?.is_none() {
            return Ok(Err(no_identity_edge_refusal(conn, viewer, dup).await?));
        }
        canonical_chain(conn, viewer, canonical, ChainLock::None).await
    }

    /// The dedup identity edge an un-mark of `dup`, marked a duplicate of
    /// `canonical`, would retract, read through `viewer` without locking:
    /// `Ok((edge, legacy_backfill))` with the edge the act selects (the newest
    /// in-force one to `canonical`) and whether the legacy backfill wrote it,
    /// or `Err` with the act's own reason when there is none (a legacy
    /// `fuzzy_dedup_claims` mark says whether the backfill can still write
    /// it). A preflight that predicts the un-mark reads it to find the mark's
    /// revert record, which is keyed by this edge.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn unmark_identity_edge_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        dup: Uuid,
        canonical: Uuid,
    ) -> Result<Result<(Uuid, bool), String>, DbError> {
        // The act's own selection (`unmark_duplicate_act_authorized_conn`),
        // without its `FOR UPDATE`: keep the two in step.
        let sql = viewer.splice(
            "SELECT e.id, \
                    COALESCE(e.properties->$4->>'tool' = $5 \
                             AND e.properties->$4->>'run_tag' = $6, false) \
               FROM edges e \
              WHERE e.source_id = $1 AND e.source_type = 'claim' \
                AND e.target_id = $2 AND e.target_type = 'claim' \
                AND e.relationship = $3 AND e.valid_to IS NULL AND e.properties ? $4 \
                /* {EDGE_VISIBILITY:e} */ \
              ORDER BY e.created_at DESC, e.id DESC LIMIT 1",
            7,
        );
        let mut q = sqlx::query_as::<_, (Uuid, bool)>(&sql)
            .bind(dup)
            .bind(canonical)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY)
            .bind(LEGACY_FUZZY_DEDUP_TOOL)
            .bind(LEGACY_IDENTITY_BACKFILL_RUN_TAG);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        match q.fetch_optional(&mut *conn).await? {
            Some(found) => Ok(Ok(found)),
            None => Ok(Err(no_identity_edge_refusal(conn, viewer, dup).await?)),
        }
    }

    /// The pairs among `ids` that an un-mark ruled distinct, read through
    /// `viewer` in one statement: every pair of claims joined, in either
    /// direction, by a RETRACTED dedup identity edge
    /// ([`DUPLICATE_IDENTITY_RELATIONSHIP`] carrying
    /// [`DUPLICATE_IDENTITY_PROPERTY`], `valid_to` set), as
    /// `(least, greatest)`. A keyless `same_as` edge is somebody's assertion,
    /// not a dedup's record, and is not read.
    ///
    /// The semantic sweep reads it once per page so that an un-mark sticks:
    /// it neither joins such a pair into one cluster nor forwards one of them
    /// at the other (backlog 9e9fdef8).
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn unmarked_duplicate_pairs_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        ids: &[Uuid],
    ) -> Result<std::collections::HashSet<(Uuid, Uuid)>, DbError> {
        if ids.len() < 2 {
            return Ok(std::collections::HashSet::new());
        }
        let sql = viewer.splice(
            "SELECT DISTINCT LEAST(e.source_id, e.target_id), GREATEST(e.source_id, e.target_id) \
               FROM edges e \
              WHERE e.source_id = ANY($1) AND e.source_type = 'claim' \
                AND e.target_id = ANY($1) AND e.target_type = 'claim' \
                AND e.source_id <> e.target_id \
                AND e.relationship = $2 AND e.valid_to IS NOT NULL AND e.properties ? $3 \
                /* {EDGE_VISIBILITY:e} */",
            4,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid)>(&sql)
            .bind(ids)
            .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
            .bind(DUPLICATE_IDENTITY_PROPERTY);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?.into_iter().collect())
    }

    /// Whether THIS session may un-mark `dup` from `canonical`: a privileged
    /// writer may; otherwise it writes the duplicate, and it writes the
    /// canonical or the canonical is public (the dedup act's FA04 attach rule,
    /// mirrored: the reversal moves rows off the canonical with administrative
    /// authority). The same predicates the act's own row security and FA04
    /// check apply.
    ///
    /// The request paths ask this on the caller's stamped transaction instead
    /// of rehearsing [`Self::unmark_duplicate_act_conn`] there: once operator
    /// binding is armed, migration 153 refuses any application session that
    /// clears a `supersedes`, whatever its authority, and the act that commits
    /// runs on the maintenance connection anyway.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn session_may_unmark_conn(
        conn: &mut sqlx::PgConnection,
        dup: ClaimId,
        canonical: ClaimId,
    ) -> Result<bool, DbError> {
        let dup_uuid: Uuid = dup.into();
        let canon_uuid: Uuid = canonical.into();
        Ok(sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
            SELECT public.epigraph_session_is_privileged_writer()
                OR (public.epigraph_session_writes_node($1, 'claim')
                    AND (public.epigraph_session_writes_node($2, 'claim')
                         OR EXISTS (SELECT 1 FROM claims k
                                     WHERE k.id = $2 AND k.visibility::text = 'public')))"#,
        )
        .bind(dup_uuid)
        .bind(canon_uuid)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Put back what a dedup repair did, from its [`DedupRevert`] record, along
    /// `canonical_chain` (the recorded canonical first, the current one last:
    /// [`UnmarkedDuplicate::chain`]; a supersession or merge since the mark
    /// carried some of the repaired rows on to a replacement and left others):
    /// re-source and re-target its edges onto `dup`, return its moved BBAs
    /// with their old tenancy, re-insert the BBAs it deleted, put its
    /// retracted edges back in force, and remove the frame bindings it added
    /// to the canonical. Returns what the belief cascade must re-derive.
    ///
    /// Each step acts only on rows still where the repair left them (an edge
    /// still pointing at the canonical, a BBA still on it); a row a later
    /// write has changed is left alone and reported in
    /// [`DedupReversal::drifted`].
    ///
    /// Runs on a PRIVILEGED session (it re-points other writers' edges and
    /// moves their BBAs), as the repair does. `viewer` is that session's: it
    /// bounds the write that settles a declared edge
    /// ([`crate::DeclaredEdge::settle`]) and stands for no privilege of its own.
    ///
    /// # Errors
    /// `DbError::InvalidData` on a non-privileged session; `DbError::QueryFailed`
    /// on a failed statement (nothing is changed).
    pub async fn reverse_marked_duplicate_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        dup: ClaimId,
        canonical_chain: &[Uuid],
        record: &DedupRevert,
    ) -> Result<DedupReversal, DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "reverse_marked_duplicate_conn (it re-points other writers' edges)",
        )
        .await?;
        let mut tx = conn.begin().await?;
        let (out, moved) =
            reverse_marked_duplicate(&mut tx, dup.into(), canonical_chain, record).await?;
        settle_moved_edges(&mut tx, viewer, &moved).await?;
        tx.commit().await?;
        Ok(out)
    }

    /// The un-mark's act and its reversal in ONE transaction on a privileged
    /// connection (the shape the semantic sweep and the tests use; a request
    /// path runs the act on the caller's stamped transaction instead).
    ///
    /// # Errors
    /// As [`Self::unmark_duplicate_act_conn`] and
    /// [`Self::reverse_marked_duplicate_conn`].
    pub async fn unmark_duplicate_with_reversal_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        dup: ClaimId,
        record: &DedupRevert,
    ) -> Result<(UnmarkedDuplicate, DedupReversal), DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "unmark_duplicate_with_reversal_conn (its reversal re-points other writers' edges)",
        )
        .await?;
        let mut tx = conn.begin().await?;
        let unmarked = Self::unmark_duplicate_act_conn(&mut tx, viewer, dup).await?;
        if record.identity_edge != Some(unmarked.identity_edge) {
            return Err(DbError::InvalidData {
                reason: format!(
                    "the revert record names identity edge {:?}, but the duplicate's in-force \
                     identity edge is {}; refusing to reverse another mark's repair",
                    record.identity_edge, unmarked.identity_edge
                ),
            });
        }
        let (reversal, moved) =
            reverse_marked_duplicate(&mut tx, dup.into(), &unmarked.chain, record).await?;
        settle_moved_edges(&mut tx, viewer, &moved).await?;
        tx.commit().await?;
        Ok((unmarked, reversal))
    }
}

/// Everything an un-mark of `dup` locks on `workflows` and `claims`, before its first
/// write: the workflows and the claims at the ends of the links it may move back, its
/// own row and the canonical's chain, in the order a mark takes them. Nothing is
/// decided here: the act reads the mark and the chain again under these locks, and a
/// link that came between gets its lock in [`reverse_marked_duplicate`].
async fn lock_rows_of_the_mark(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    dup: Uuid,
) -> Result<(), DbError> {
    let sql = viewer.splice(
        "SELECT c.supersedes FROM claims c \
          WHERE c.id = $1 AND c.is_current = false /* {VISIBILITY:c} */",
        2,
    );
    let mut q = sqlx::query_scalar::<_, Option<Uuid>>(&sql).bind(dup);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    let Some(canonical) = q.fetch_optional(&mut *conn).await?.flatten() else {
        return Ok(());
    };
    let Ok(chain) = canonical_chain(&mut *conn, viewer, canonical, ChainLock::None).await? else {
        return Ok(());
    };
    crate::repos::edge::EdgeRepository::lock_claims_of_unmark_conn(conn, dup, &chain).await
}

/// Why the un-mark refuses `dup`, retired with no in-force dedup identity edge
/// to the claim it supersedes: [`legacy_mark_refusal`]'s reason for a legacy
/// `fuzzy_dedup_claims` mark, otherwise that it was retired by another act.
async fn no_identity_edge_refusal(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    dup: Uuid,
) -> Result<String, DbError> {
    if let Some(why) = legacy_mark_refusal(conn, viewer, dup).await? {
        return Ok(why);
    }
    Ok(
        "has no dedup identity edge to the claim it supersedes (it was retired by another \
        act, or marked before identity edges were recorded)"
            .to_string(),
    )
}

/// Why the un-mark refuses `dup`, retired with no dedup identity edge, when it
/// is a legacy `fuzzy_dedup_claims` mark (its `deduped_by` names
/// [`LEGACY_FUZZY_DEDUP_TOOL`]); `None` for any other claim. Says whether the
/// backfill can still reconstruct the edge (by its own selection,
/// [`LEGACY_MARK_RECONSTRUCTABLE_SQL`]) and, if not, why not. Read through the
/// un-mark's viewer, like every read of the act.
async fn legacy_mark_refusal(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    dup: Uuid,
) -> Result<Option<String>, DbError> {
    let sql = viewer.splice(
        &format!(
            "SELECT COALESCE(({LEGACY_MARK_RECONSTRUCTABLE_SQL}), false), \
                    'deduped' = ANY(COALESCE(c.labels, ARRAY[]::text[])), \
                    c.properties->>'deduped_into', c.supersedes \
               FROM claims c \
              WHERE c.id = $1 AND c.properties->>'deduped_by' = $2 /* {{VISIBILITY:c}} */"
        ),
        3,
    );
    let mut q = sqlx::query_as::<_, (bool, bool, Option<String>, Option<Uuid>)>(&sql)
        .bind(dup)
        .bind(LEGACY_FUZZY_DEDUP_TOOL);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    let Some((reconstructable, labelled, deduped_into, supersedes)) =
        q.fetch_optional(&mut *conn).await?
    else {
        return Ok(None);
    };
    let head = format!(
        "is a legacy {LEGACY_FUZZY_DEDUP_TOOL} mark (made by raw SQL, without an identity edge)"
    );
    if reconstructable {
        return Ok(Some(format!(
            "{head} whose same_as identity edge has not been reconstructed yet; an operator's \
             `backfill_dedup_identity_edges --apply` writes it, after which the mark can be \
             un-marked"
        )));
    }
    let why = if !labelled {
        "it no longer carries the `deduped` label the mark wrote".to_string()
    } else {
        match (deduped_into, supersedes) {
            (None, _) => "it records no deduped_into".to_string(),
            (Some(into), Some(sup)) if into != sup.to_string() => {
                format!("its supersedes {sup} is no longer the claim the mark named (deduped_into {into})")
            }
            (Some(into), _) => {
                format!("it no longer supersedes the claim the mark named (deduped_into {into})")
            }
        }
    };
    Ok(Some(format!(
        "{head} that backfill_dedup_identity_edges cannot reconstruct: {why}; it cannot be \
         un-marked"
    )))
}

/// The checks, the one `claims` UPDATE and the identity edge of a dedup's act.
/// The callers ([`ClaimRepository::mark_duplicate_act_attributed_conn`],
/// [`ClaimRepository::mark_duplicate_with_repair_attributed_conn`]) own the
/// transaction. Returns the identity edge and whether the reason was withheld
/// ([`either_sealed_conn`]). The edge is attested at
/// INSERT by `key` when one is given (backlog `dae795f8`).
async fn mark_duplicate_act(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    dup_uuid: Uuid,
    canon_uuid: Uuid,
    provenance: &DuplicateProvenance,
) -> Result<MarkedDuplicate, DbError> {
    use sqlx::Acquire;
    if dup_uuid == canon_uuid {
        // Input: a claim cannot be its own duplicate.
        return Err(DbError::Refused {
            kind: crate::RefusalKind::Input,
            message: "mark_duplicate: dup == canonical".into(),
        });
    }
    // The canonical must exist and be CURRENT: a mark onto a retired claim
    // names a canonical the caller never saw as one, which the un-mark then
    // has to follow or refuse. A plain read, not FOR SHARE
    // (that would take the UPDATE policy on the caller's stamped session); a
    // concurrent retirement after it makes an ordinary chain, which the
    // un-mark already orders. It must also be COMMITTED (migration 417): a mark
    // retires a claim, and only a claim that is part of the graph may stand in
    // its place. No lock is needed for that either, since a committed claim
    // stays committed.
    let canon: Option<(bool, String)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
        SELECT COALESCE(is_current, true), candidate_state::text FROM claims WHERE id = $1"#,
    )
    .bind(canon_uuid)
    .fetch_optional(&mut *conn)
    .await?;
    match canon
        .as_ref()
        .map(|(current, state)| (*current, state.as_str()))
    {
        None => {
            return Err(DbError::NotFound {
                entity: "Claim".into(),
                id: canon_uuid,
            })
        }
        // State: the canonical was retired before this mark.
        Some((false, _)) => {
            return Err(DbError::Refused {
                kind: crate::RefusalKind::State,
                message: format!(
                    "mark_duplicate: canonical {canon_uuid} is not current; refusing to build a \
                     dedup chain onto a retired claim"
                ),
            })
        }
        Some((true, "committed")) => {}
        Some((true, "candidate")) => return Err(DbError::waiting_candidate("claim", canon_uuid)),
        // State: a rejected claim is a record, not part of the graph.
        Some((true, _)) => {
            return Err(DbError::Refused {
                kind: crate::RefusalKind::State,
                message: format!(
                    "mark_duplicate: canonical {canon_uuid} was rejected in review, so no claim \
                     can be marked a duplicate of it; nothing was written"
                ),
            })
        }
    }
    // Before the first row lock: the duplicate's row and the ends of the links the
    // mark moves, in one order.
    crate::repos::edge::EdgeRepository::lock_claims_of_retirement_conn(
        &mut *conn,
        &[dup_uuid],
        canon_uuid,
    )
    .await?;
    let row: Option<(Option<Uuid>, bool, bool)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
        SELECT supersedes, COALESCE(is_current, true), candidate_state = 'candidate'
          FROM claims WHERE id = $1 FOR UPDATE"#,
    )
    .bind(dup_uuid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((existing, dup_current, dup_waits)) = row else {
        return Err(DbError::NotFound {
            entity: "Claim".into(),
            id: dup_uuid,
        });
    };
    if existing.is_some() {
        // State: the duplicate is already retired into another claim.
        return Err(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: format!("Claim {dup_uuid} already superseded; refusing to overwrite"),
        });
    }
    if !dup_current {
        // State: the duplicate is already retired with `supersedes` left NULL
        // (a retraction, a revision's predecessor, a deprecation or a
        // withdrawal). A mark would assert a second reason for a retirement
        // that has one, and its un-mark would then make the claim current
        // again and clear the first act's record (backlog 5f0c974a). Read
        // under the row lock above, so a retirement racing this mark is seen.
        return Err(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: format!(
                "mark_duplicate: claim {dup_uuid} is already retired; refusing to mark a claim \
                 that is not current as a duplicate"
            ),
        });
    }
    if dup_waits {
        // State: a claim waiting for review leaves the queue by a decision on
        // it. A rejected claim may be marked: nothing on it moves onto the
        // canonical (`repair_marked_duplicate`).
        return Err(DbError::waiting_candidate("claim", dup_uuid));
    }
    // Null both embedding columns in the same statement as is_current=false
    // so the CHECK constraint chk_deprecated_no_embedding (migration 052)
    // is not violated mid-transaction. Dropping it from semantic search is
    // the same invariant as supersede() and deprecate_claim().
    //
    // The typed retirement record (an identity, into the canonical) lands in
    // the same statement.
    let retire_sql = format!(
        "{drop_space_vectors}\
         UPDATE claims \
         SET supersedes = $1, is_current = false, embedding = NULL, \
             embedding_3072 = NULL, {record}, updated_at = NOW() \
         WHERE id = $2",
        drop_space_vectors = drop_space_vectors_cte("= $2"),
        record = retirement_record_set_sql("$3", "$1", "$4"),
    );
    sqlx::query(&retire_sql)
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(RETIRED_KIND_IDENTITY)
        .bind(provenance.marked_by)
        .execute(&mut *conn)
        .await?;
    // The caller's words about a sealed claim are not kept. Asked here, where
    // the transaction holds the duplicate's row, and the canonical's key share
    // through `supersedes`' foreign key: a seal of either that was in flight
    // has committed.
    let mut provenance = provenance.clone();
    let reason_withheld = provenance.reason.is_some()
        && either_sealed_conn(&mut *conn, [dup_uuid, canon_uuid]).await?;
    if reason_withheld {
        provenance.reason = None;
        provenance.reason_withheld = Some(CLAIM_SEALED.to_string());
    }
    // The identity, as a traversable and attributed graph fact: one `same_as`
    // edge duplicate -> canonical carrying who marked it, how and when.
    // `supersedes` stays the pointer readers already follow; the edge is what
    // an audit or an un-mark reads.
    //
    // Written AFTER the UPDATE above on purpose: `auto_create_factor_from_edge`
    // skips an edge with a non-current endpoint, so the identity edge never
    // becomes a belief factor between the pair. `same_as` is in no DS auto-wire
    // list either, so no BBA is keyed to it.
    //
    // It is the caller's own row (its tenancy is derived from the two
    // endpoints), so it lands on the caller's stamped transaction with the act.
    // The repair's resource and collision clauses all exclude edges whose
    // other end is the canonical, so the edge stays on the duplicate.
    let provenance_json = serde_json::to_value(&provenance).map_err(|e| DbError::InvalidData {
        reason: format!("mark_duplicate: provenance does not serialize: {e}"),
    })?;
    // The properties are built by the database on this transaction, exactly
    // as the INSERT used to build them (the session principal, the
    // transaction's `now()`, in their JSONB spelling), so the attested row
    // carries the same document an unsigned one does.
    let properties: serde_json::Value = sqlx::query_scalar(
        r#"SELECT jsonb_build_object($1::text,
                      jsonb_strip_nulls(jsonb_build_object(
                          'marked_by', public.epigraph_principal_id()))
                      || $2::jsonb
                      || jsonb_build_object('marked_at', now()))"#,
    )
    .bind(DUPLICATE_IDENTITY_PROPERTY)
    .bind(&provenance_json)
    .fetch_one(&mut *conn)
    .await?;
    // Migration 369 refuses the key on any write whose transaction has not
    // declared itself the act: declared here for this INSERT alone, inside a
    // savepoint of its own, so an error rolls the declaration back with the
    // INSERT and no later write of the caller's transaction can carry it.
    let mut sp = conn.begin().await?;
    declare_dedup_identity(&mut sp, true).await?;
    let edge = crate::repos::edge::EdgeRepository::create_signed_conn(
        &mut sp,
        key,
        dup_uuid,
        "claim",
        canon_uuid,
        "claim",
        DUPLICATE_IDENTITY_RELATIONSHIP,
        Some(properties),
        None,
        None,
    )
    .await?;
    declare_dedup_identity(&mut sp, false).await?;
    sp.commit().await?;
    Ok(MarkedDuplicate {
        identity_edge: edge,
        reason_withheld,
    })
}

/// Declare [`DEDUP_IDENTITY_SETTING`] on `conn`'s transaction (`on`) or clear
/// it (`off`). Only the dedup act's identity-edge writer
/// ([`mark_duplicate_act`]) and the legacy backfill call it, each around its
/// own single INSERT.
async fn declare_dedup_identity(conn: &mut sqlx::PgConnection, on: bool) -> Result<(), DbError> {
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(DEDUP_IDENTITY_SETTING)
        .bind(if on { "on" } else { "" })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The dedup's repair of the edge and derived-record layers, unchecked: the
/// callers establish the privilege and the committed (or same-transaction)
/// act first, and own the transaction.
///
/// # Why the edge migration alone corrupts belief
/// See [`ClaimRepository::mark_duplicate_with_repair`]: without the two
/// derived-record repairs below, the collision guards ORPHAN BBAs and the
/// retarget STRANDS them.
///
/// # A rejected duplicate hands nothing over
/// Its links, evidence and frames were never accepted (migration 417), so they
/// stay on it: the canonical believes what it did before the mark. The state
/// is final, so the deferred replay decides the same.
async fn repair_marked_duplicate(
    conn: &mut sqlx::PgConnection,
    dup_uuid: Uuid,
    canon_uuid: Uuid,
) -> Result<DedupRepair, DbError> {
    // The act's identity edge, which keys this repair's revert record (a
    // mark made before identity edges existed has none).
    let identity_edge: Option<Uuid> = sqlx::query_scalar(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         SELECT id FROM edges
          WHERE source_id = $1 AND source_type = 'claim'
            AND target_id = $2 AND target_type = 'claim'
            AND relationship = $3 AND valid_to IS NULL AND properties ? $4
          ORDER BY created_at DESC, id DESC LIMIT 1"#,
    )
    .bind(dup_uuid)
    .bind(canon_uuid)
    .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
    .bind(DUPLICATE_IDENTITY_PROPERTY)
    .fetch_optional(&mut *conn)
    .await?;

    let rejected: bool = sqlx::query_scalar(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         SELECT EXISTS (SELECT 1 FROM claims WHERE id = $1 AND candidate_state = 'rejected')"#,
    )
    .bind(dup_uuid)
    .fetch_one(&mut *conn)
    .await?;
    if rejected {
        return Ok(DedupRepair {
            revert: DedupRevert {
                identity_edge,
                ..DedupRevert::default()
            },
            ..DedupRepair::default()
        });
    }

    // Migrate edges off the now-non-current duplicate onto the canonical
    // claim, mirroring supersede()'s edge migration — otherwise edges to/from
    // third claims dangle at a claim that no longer surfaces. Unlike supersede
    // (which targets a freshly-minted claim with no pre-existing edges), the
    // canonical here already exists, so we must guard against two collision
    // classes before running the UPDATEs:
    //
    //   1. Self-loops: `dup→canonical` or `canonical→dup` edges that would
    //      become `canonical→canonical` after migration (handled by the
    //      `AND NOT (... = $1)` filters in the UPDATE clauses below).
    //
    //   2. Diamond duplicates: a third claim T that has edges to *both* dup
    //      and canonical with the same relationship — e.g.
    //      `T→[CORROBORATES]→dup` AND `T→[CORROBORATES]→canonical`.
    //      Migrating the dup edge to point at canonical would produce a
    //      second `T→[CORROBORATES]→canonical` triple, tripping the partial
    //      unique index `idx_edges_unique_triple_non_authored`
    //      (migration 017, covers all relationship types except AUTHORED)
    //      and rolling back the whole transaction before `is_current` is
    //      flipped.  Pre-delete the redundant dup edges so the UPDATE only
    //      touches survivors.  AUTHORED edges are excluded because the
    //      partial index does not cover them, and they are meant to
    //      accumulate (migration 017 explicitly allows multiple AUTHORED
    //      edges per triple).
    //
    // The 'supersedes' edges (dedup/lineage trail) are preserved throughout,
    // in either spelling: a legacy upper-case `SUPERSEDES` edge is lineage
    // too, so neither the collision guards nor the re-points touch it
    // (supersede SPEC §5.1, K2).
    //
    // A NON-PUBLIC duplicate also keeps its `executes` edges
    // (`NON_PUBLIC_FROZEN_RELATIONSHIPS`, OD-32): they name the steps of a
    // frozen workflow generation, so neither the collision guards nor the
    // migration below touch them. Read from the duplicate's row, so the
    // deferred replay gives the same result. Every shipped `executes` writer
    // is workflow-sourced, so only the incoming retarget below meets one
    // today; the outgoing clauses and the claim-sourced incoming collision
    // guard cover a claim-sourced `executes`, which the edges table accepts.
    //
    // That incoming retarget can move a workflow's `executes` edge onto the
    // canonical's step lineage: serialize with an `evolve_step` of it first.
    crate::repos::edge::EdgeRepository::lock_claims_of_links_conn(
        &mut *conn,
        &[dup_uuid, canon_uuid],
    )
    .await?;
    lock_repoint_destination(&mut *conn, canon_uuid).await?;
    crate::repos::edge::EdgeRepository::lock_links_between_claims_conn(&mut *conn, &[dup_uuid])
        .await?;
    // The duplicate's role, before any edge below moves or is retracted.
    let compound_duplicate = crate::repos::claim_role::is_compound_by_definer(&mut *conn, dup_uuid)
        .await?
        .then_some(dup_uuid);
    let frozen = non_public_frozen_relationships(&mut *conn, dup_uuid).await?;
    // Agents' authorship of the duplicate and act-marked edges stay on it
    // (ruling R-133, as in `migrate_superseded_edges`), and so do the
    // document ingest's own edges (`INGEST_WRITTEN_FROZEN`). Both point AT the
    // claim they record, so the incoming re-point tests them. The incoming
    // collision guards test the act marker too: an edge the re-point leaves on
    // the duplicate never moves, so it cannot collide, and retracting it would
    // drop exactly the record K1 keeps (a claim-sourced edge can carry the
    // marker: MCP `link_epistemic` / `link_hierarchical` do not refuse it).
    // They never meet an agent-sourced edge (they act on claim-sourced ones),
    // nor an ingest-marked one (every `INGEST_WRITTEN_SHAPES` source is an
    // agent or a paper, and migrations 198 / 208 reserve the marker). The
    // outgoing re-point moves act-marked edges, so the outgoing guard still
    // retracts a colliding one.
    let agent_authorship: Vec<String> = STEP_LINEAGE_AGENT_AUTHORSHIP_RELATIONSHIPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let act_tools: Vec<String> = SUPERSEDE_ACT_TOOLS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    // An execution record stays on the duplicate, the claim that was executed
    // (backlog 4cca5b35, as in `migrate_superseded_edges`): an edge to a run,
    // span or measured result, and, when the duplicate is a workflow step, an
    // edge to an `experiment` or to an `actual` / `observation` claim, or a
    // `deviates_from`. The collision guards skip the claim-to-claim records
    // too: an edge that never moves cannot collide, and retracting it would
    // drop the record. Read before the re-points, which can move the step's
    // `executes` edge.
    let steps = retired_steps(&mut *conn, &[dup_uuid], &[canon_uuid]).await?;
    let (record_labels, record_relationships, step_record_types) =
        step_record_sets(!steps.is_empty());
    let execution_records: Vec<String> = EXECUTION_RECORD_ENDPOINT_TYPES
        .iter()
        .map(|s| (*s).to_string())
        .chain(step_record_types)
        .collect();

    // Drop incoming dup-edges whose migrated triple already exists on canonical.
    // Alias the outer table as `e` so the correlated subquery references
    // `e.source_id`, `e.source_type`, `e.relationship` unambiguously.
    // Without the alias, unqualified column names inside the EXISTS bind to
    // `edges e2` (innermost scope in PostgreSQL), making the predicate
    // tautological and causing false-positive deletions of edges that should
    // be migrated.
    // `RETURNING id, target_id` (here and on the two pre-deletes below) is
    // the only addition to these statements: the edge rows are about to be
    // gone, and their edge-slot BBAs (`slot_id = id`) — which live on
    // `target_id` — have to be deleted with them, so the ids must be
    // captured before the DELETE commits.
    let mut deleted_edges: Vec<(Uuid, Uuid)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
         UPDATE edges AS e SET valid_to = now()
         WHERE e.target_id = $2 AND e.target_type = 'claim'
         AND lower(e.relationship) <> 'supersedes' AND e.relationship != 'AUTHORED'
         AND NOT (e.relationship = ANY($3))
         AND NOT (e.relationship = 'same_as' AND e.properties ? 'dedup')
         AND NOT COALESCE(e.properties->>$5 = ANY($4), false)
         AND e.source_type = 'claim' AND e.source_id != $1
         AND e.valid_to IS NULL
         AND NOT (e.relationship = ANY($7))
         AND NOT EXISTS (SELECT 1 FROM claims r WHERE r.id = e.source_id AND r.labels && $6)
         AND EXISTS (
         SELECT 1 FROM edges e2
         WHERE e2.source_id = e.source_id
         AND e2.source_type = e.source_type
         AND e2.target_id = $1
         AND e2.target_type = 'claim'
         AND e2.relationship = e.relationship
         AND (e2.valid_to IS NULL OR e2.valid_to > now())
         )
         RETURNING e.id, e.target_id"#,
    )
    .bind(canon_uuid)
    .bind(dup_uuid)
    .bind(&frozen)
    .bind(&act_tools)
    .bind(SUPERSEDE_ACT_PROPERTY)
    .bind(&record_labels)
    .bind(&record_relationships)
    .fetch_all(&mut *conn)
    .await?;

    // Drop outgoing dup-edges whose migrated triple already exists on canonical.
    // Same aliasing discipline: `e.target_id`, `e.target_type`, `e.relationship`
    // must refer to the outer (being-deleted) row, not the subquery table.
    deleted_edges.extend(
        sqlx::query_as::<_, (Uuid, Uuid)>(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
             UPDATE edges AS e SET valid_to = now()
             WHERE e.source_id = $2 AND e.source_type = 'claim'
             AND lower(e.relationship) <> 'supersedes' AND e.relationship != 'AUTHORED'
             AND NOT (e.relationship = ANY($3))
             AND NOT (e.relationship = 'same_as' AND e.properties ? 'dedup')
             AND e.target_type = 'claim' AND e.target_id != $1
             AND e.valid_to IS NULL
             AND NOT (e.relationship = ANY($5))
             AND NOT EXISTS (SELECT 1 FROM claims r WHERE r.id = e.target_id AND r.labels && $4)
             AND EXISTS (
             SELECT 1 FROM edges e2
             WHERE e2.source_id = $1
             AND e2.source_type = 'claim'
             AND e2.target_id = e.target_id
             AND e2.target_type = e.target_type
             AND e2.relationship = e.relationship
             AND (e2.valid_to IS NULL OR e2.valid_to > now())
             )
             RETURNING e.id, e.target_id"#,
        )
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(&frozen)
        .bind(&record_labels)
        .bind(&record_relationships)
        .fetch_all(&mut *conn)
        .await?,
    );

    // Pair-key collision guard for every relationship with a
    // direction-agnostic partial unique index: `alternative_of` (042/091) and
    // `shifted_to` (358). [`crate::PAIR_UNIQUE_RELATIONSHIPS`] is the one list
    // this site and `consolidate` both read.
    //
    // Those indexes are keyed on
    // `(LEAST(source_id,target_id), GREATEST(source_id,target_id))`, so the
    // pair {A,B} is unique *regardless of direction*, for `shifted_to` too
    // although that relationship is directional.  The two directional
    // pre-deletes above only recognise same-`(source,target,relationship)`
    // triples, so they miss the case where `dup` and `canonical` are joined
    // to a common third claim T by edges of *opposite* orientation (e.g.
    // `dup→T` and `T→canonical`).  Migrating `dup→canonical` would then
    // rewrite `dup→T` into `canonical→T`, whose pair key {canonical,T}
    // collides with the existing `T→canonical` edge, tripping the unique
    // index and rolling the whole transaction back before `is_current` is
    // flipped (backlog 2905150e / issue #286).
    //
    // Retract the redundant dup-side edge whenever `canonical` already
    // shares an edge OF THE SAME RELATIONSHIP with the same third claim.
    // `e2.relationship = e.relationship`, not a second `ANY($5)`: the indexes
    // are PER-relationship partial indexes, so an `alternative_of` and a
    // `shifted_to` edge over one pair do not collide, and neither may retract
    // the other.  Edges where `canonical` is itself an endpoint are left for
    // the self-loop guards in the migration UPDATEs below. An INCOMING
    // (`T→dup`) edge carrying the act marker is left alone: the incoming
    // re-point keeps it on the duplicate, so it cannot collide (as in the
    // incoming guard above). So is an edge to a step's record claim, in either
    // direction (no pair-unique relationship is itself an execution record).
    let pair_unique: Vec<String> = crate::repos::edge::PAIR_UNIQUE_RELATIONSHIPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    deleted_edges.extend(
        sqlx::query_as::<_, (Uuid, Uuid)>(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
             UPDATE edges AS e SET valid_to = now()
             WHERE e.relationship = ANY($5)
             AND e.valid_to IS NULL
             AND e.source_type = 'claim' AND e.target_type = 'claim'
             AND (e.source_id = $2 OR e.target_id = $2)
             AND e.source_id != $1 AND e.target_id != $1
             AND NOT (e.target_id = $2 AND COALESCE(e.properties->>$4 = ANY($3), false))
             AND NOT EXISTS (SELECT 1 FROM claims r
             WHERE r.id = CASE WHEN e.source_id = $2 THEN e.target_id ELSE e.source_id END
             AND r.labels && $6)
             AND EXISTS (
             SELECT 1 FROM edges e2
             WHERE e2.relationship = e.relationship
             AND e2.source_type = 'claim' AND e2.target_type = 'claim'
             AND e2.id <> e.id
             AND (e2.valid_to IS NULL OR e2.valid_to > now())
             AND LEAST(e2.source_id, e2.target_id) =
             LEAST($1, CASE WHEN e.source_id = $2 THEN e.target_id ELSE e.source_id END)
             AND GREATEST(e2.source_id, e2.target_id) =
             GREATEST($1, CASE WHEN e.source_id = $2 THEN e.target_id ELSE e.source_id END)
             )
             RETURNING e.id, e.target_id"#,
        )
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(&act_tools)
        .bind(SUPERSEDE_ACT_PROPERTY)
        .bind(&pair_unique)
        .bind(&record_labels)
        .fetch_all(&mut *conn)
        .await?,
    );

    // ── Derived-record repair, part 1: no ORPHANS ────────────────────────
    // Every edge the three guards just retracted takes its edge-factor BBA
    // with it. Without this, the BBA outlives its edge (nothing cascades from
    // `edges` to `mass_functions`) and keeps being combined into the target's
    // belief forever. These BBAs are routinely other writers' rows; this runs
    // on a privileged session (the caller's precondition), so it is the plain
    // statement (migration 117).
    let deleted_edge_ids: Vec<Uuid> = deleted_edges.iter().map(|(id, _)| *id).collect();
    // The rows are about to be deleted, so the revert record keeps them whole.
    // Only LIVE rows: `delete_edge_bbas` keeps a retracted one (migration 184,
    // rulings R-79 / R-103) keyed on its retracted edge, so the record must
    // not name it as deleted.
    let mut deleted_rows: Vec<serde_json::Value> = if deleted_edge_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             SELECT to_jsonb(mf) FROM mass_functions mf
              WHERE mf.slot_kind = 'edge' AND mf.slot_id = ANY($1) AND mf.retracted_at IS NULL
              ORDER BY mf.id"#,
        )
        .bind(&deleted_edge_ids)
        .fetch_all(&mut *conn)
        .await?
    };
    let deleted_bbas = crate::repos::mass_function::delete_edge_bbas(
        &mut *conn,
        &deleted_edge_ids,
        crate::repos::mass_function::EdgeBbaCascade::DedupRetractedEdge,
    )
    .await?;

    // The tenancy of every in-force edge on the duplicate, before the
    // re-points below make the edge tenancy trigger re-derive it; the revert
    // record keeps the re-pointed ones.
    let edge_tenancy_before: Vec<EdgeTenancy> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         SELECT e.id, e.owner_group_id, e.visibility::text AS visibility, e.co_owner_group_id,
                e.declared_owner_group_id, e.declared_co_owner_group_id,
                CASE WHEN e.declared_owner_group_id IS NOT NULL THEN ARRAY(
                    SELECT s.g FROM public.epigraph_node_tenancy(e.source_id, e.source_type) s
                     WHERE s.v = 'group'
                    UNION
                    SELECT t.g FROM public.epigraph_node_tenancy(e.target_id, e.target_type) t
                     WHERE t.v = 'group') END AS endpoint_group_ids
           FROM edges e
          WHERE e.valid_to IS NULL
            AND ((e.target_id = $1 AND e.target_type = 'claim')
                 OR (e.source_id = $1 AND e.source_type = 'claim'))"#,
    )
    .bind(dup_uuid)
    .fetch_all(&mut *conn)
    .await?;

    let retargeted: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE edges SET target_id = $1 \
         WHERE target_id = $2 AND target_type = 'claim' \
           AND lower(relationship) <> 'supersedes' \
           AND valid_to IS NULL \
           -- Retracted edges do NOT migrate. A withdrawn assertion was made
           -- ABOUT the duplicate; re-pointing it at the canonical claim would
           -- rewrite history, and it would also leave two rows for the same
           -- pair (one live, one retracted) where callers expect one.
           AND NOT (source_type = 'claim' AND source_id = $1) \
           AND NOT (relationship = ANY($3)) \
           -- A dedup identity edge names the claim its duplicate SUPERSEDES;
           -- it stays with it when that claim is itself marked a duplicate.
           AND NOT (relationship = 'same_as' AND properties ? 'dedup') \
           -- An agent's authorship of the duplicate, and an edge carrying
           -- the act marker, record who stated or wrote THAT content; the
           -- canonical is content they never saw (ruling R-133).
           AND NOT (source_type = 'agent' AND relationship = ANY($4)) \
           AND NOT COALESCE(properties->>$6 = ANY($5), false) \
           -- The document ingest's own edges stay on the row its ingest
           -- created or found (`INGEST_WRITTEN_FROZEN`).
           AND NOT (properties ? $7 OR labels @> ARRAY[$8]::text[]) \
           -- Execution records stay on the claim that was executed.
           AND NOT (source_type = ANY($9)) \
           AND NOT (relationship = ANY($11)) \
           AND NOT (source_type = 'claim' \
                    AND EXISTS (SELECT 1 FROM claims r \
                                 WHERE r.id = edges.source_id AND r.labels && $10)) \
         RETURNING id",
    )
    .bind(canon_uuid)
    .bind(dup_uuid)
    .bind(&frozen)
    .bind(&agent_authorship)
    .bind(&act_tools)
    .bind(SUPERSEDE_ACT_PROPERTY)
    .bind(INGEST_WRITTEN_FROZEN)
    .bind(INGEST_WRITTEN_FROZEN_LABEL)
    .bind(&execution_records)
    .bind(&record_labels)
    .bind(&record_relationships)
    .fetch_all(&mut *conn)
    .await?;

    // ── Derived-record repair, part 2: no STRANDINGS ─────────────────────
    // Those edges now point at `canonical`, but their BBAs still sit on
    // `dup`. Move them, so `canonical` counts the supporters its edges say it
    // has.
    let retargeted_ids: Vec<Uuid> = retargeted.into_iter().map(|(id,)| id).collect();
    let mut moved_bbas = 0_u64;
    let mut dropped_duplicate_copies = 0_u64;
    let mut skipped_false_bindings = 0_u64;
    let mut kept_on_duplicate_by_retracted_holder: Vec<Uuid> = Vec::new();
    let mut copied_frames: Vec<Uuid> = Vec::new();
    let mut canonical_frame_inputs: Vec<Uuid> = Vec::new();
    let mut moved_rows: Vec<MovedBba> = Vec::new();

    // Part 3 (below) pools the duplicate's own belief inputs on the canonical,
    // unless the canonical is a COMPOUND (an in-force `decomposes_to`
    // out-edge): under atom-level belief a compound is a query over its atoms
    // and takes no BBA of its own, so nothing is moved onto one.
    let canonical_is_compound: bool = sqlx::query_scalar(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         SELECT EXISTS (SELECT 1 FROM edges e
                         WHERE e.source_id = $1 AND e.source_type = 'claim'
                           AND e.relationship = 'decomposes_to' AND e.valid_to IS NULL)"#,
    )
    .bind(canon_uuid)
    .fetch_one(&mut *conn)
    .await?;
    let poolable_sql = poolable_bba_sql();
    let poolable: Vec<Uuid> = if canonical_is_compound {
        Vec::new()
    } else {
        sqlx::query_scalar(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             SELECT mf.id FROM mass_functions mf
              WHERE mf.claim_id = $2 AND {poolable_sql}
                AND NOT EXISTS ({CANONICAL_HOLDS_KEY_SQL})
                AND NOT EXISTS ({CANONICAL_HOLDS_LIVE_TWIN_SQL})
                AND mf.slot_kind IS DISTINCT FROM 'dedup_moved'
              ORDER BY mf.id"#
        ))
        .bind(canon_uuid)
        .bind(dup_uuid)
        .fetch_all(&mut *conn)
        .await?
    };
    // Backlog f592b351: the duplicate's LIVE poolable rows whose key the
    // canonical holds only with a RETRACTED row, and of whose view the
    // canonical holds no live twin (`CANONICAL_HOLDS_LIVE_TWIN_SQL`: a live
    // row at the key, or, for an unslotted row, a live `dedup_moved` row of
    // the same source and frame an earlier repair moved there). The retracted
    // row keeps its key (ruling R-103); a row with no perspective, no slot and
    // a source agent moves anyway, re-keyed onto the slot ('dedup_moved',
    // dup) (part 3), and every other such row stays on the duplicate and is
    // reported. An unslotted `edge_factor` row stays too: the cache
    // admissibility rule (`derivation_scope::cache_admissible_predicate`,
    // mirrored by migration 267's foreign-cache definer) admits it for having
    // no perspective and no slot, so a slot would change how it is folded.
    // A live row already on a `dedup_moved` slot is reported here as well: it
    // never moves again (part 3), so the chain D -> C -> E cannot give E a
    // second view of its source, and D's un-mark still finds it on C.
    let (rekeyable, live_rows_left_on_duplicate): (Vec<Uuid>, Vec<Uuid>) = if canonical_is_compound
    {
        (Vec::new(), Vec::new())
    } else {
        let rows: Vec<(Uuid, bool)> = sqlx::query_as(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             SELECT mf.id,
                    (mf.perspective_id IS NULL AND mf.slot_kind IS NULL
                     AND mf.source_agent_id IS NOT NULL
                     AND mf.combination_method IS DISTINCT FROM 'edge_factor')
               FROM mass_functions mf
              WHERE mf.claim_id = $2 AND {poolable_sql} AND mf.retracted_at IS NULL
                AND ((EXISTS ({CANONICAL_HOLDS_KEY_SQL})
                      AND NOT EXISTS ({CANONICAL_HOLDS_LIVE_TWIN_SQL}))
                     OR mf.slot_kind = 'dedup_moved')
              ORDER BY mf.id"#
        ))
        .bind(canon_uuid)
        .bind(dup_uuid)
        .fetch_all(&mut *conn)
        .await?;
        let mut rekeyable = Vec::new();
        let mut left = Vec::new();
        for (id, can_rekey) in rows {
            if can_rekey {
                rekeyable.push(id);
            } else {
                left.push(id);
            }
        }
        (rekeyable, left)
    };

    if !retargeted_ids.is_empty() || !poolable.is_empty() || !rekeyable.is_empty() {
        // `canonical` must be assigned to every frame whose BBAs it is about
        // to inherit, or the frame-scoped read paths
        // (`claim_frames.hypothesis_index`) would not see them. The copy is
        // the claim's own row (a privileged insert inherits the claim's
        // tenancy), and it never overwrites an existing assignment.
        //
        // One exception, which the administrative authority this runs with
        // must not erase: a `binary_truth` binding at a non-zero index (FALSE)
        // is not copied onto a canonical owned by a different group than the
        // duplicate. That index is what every reader takes as the claim's own
        // truth, and a dedup by the duplicate's writer is no licence to set it
        // on somebody else's claim (FA07, review finding W2; the caller's act
        // refuses the case it can see).
        skipped_false_bindings = sqlx::query_scalar::<_, i64>(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             SELECT count(*) FROM claim_frames cf
               JOIN frames f ON f.id = cf.frame_id
               JOIN claims d ON d.id = $2
               JOIN claims c ON c.id = $1
              WHERE cf.claim_id = $2
                AND f.name = 'binary_truth' AND cf.hypothesis_index IS DISTINCT FROM 0
                AND c.owner_group_id IS DISTINCT FROM d.owner_group_id
                AND NOT EXISTS (SELECT 1 FROM claim_frames c2
                                 WHERE c2.claim_id = $1 AND c2.frame_id = cf.frame_id)"#,
        )
        .bind(canon_uuid)
        .bind(dup_uuid)
        .fetch_one(&mut *conn)
        .await
        .map(|n| u64::try_from(n).unwrap_or(0))?;
        copied_frames = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index)
             SELECT $1, cf.frame_id, cf.hypothesis_index FROM claim_frames cf
               JOIN frames f ON f.id = cf.frame_id
               JOIN claims d ON d.id = $2
               JOIN claims c ON c.id = $1
              WHERE cf.claim_id = $2
                AND NOT (f.name = 'binary_truth' AND cf.hypothesis_index IS DISTINCT FROM 0
                         AND c.owner_group_id IS DISTINCT FROM d.owner_group_id)
             ON CONFLICT (claim_id, frame_id) DO NOTHING
             RETURNING frame_id"#,
        )
        .bind(canon_uuid)
        .bind(dup_uuid)
        .fetch_all(&mut *conn)
        .await?;
        if !copied_frames.is_empty() {
            canonical_frame_inputs = sqlx::query_scalar(&format!(
                r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
                 SELECT mf.id FROM mass_functions mf
                  WHERE mf.claim_id = $1 AND mf.frame_id = ANY($2) AND NOT {}
                  ORDER BY mf.id"#,
                crate::repos::mass_function::cached_combination_predicate("mf.")
            ))
            .bind(canon_uuid)
            .bind(&copied_frames)
            .fetch_all(&mut *conn)
            .await?;
        }

        // Guard `mass_functions_unique_per_key` (claim_id, frame_id,
        // source_agent_id, perspective_id, slot_kind, slot_id, NULLS NOT
        // DISTINCT -- migrations 034, 267): when `canonical` already holds a
        // LIVE row on an incoming edge's slot, the duplicate's LIVE copy is dropped and the canonical
        // keeps its own. Both carry the same edge, frame and source agent; only
        // the moment their masses were frozen differs, and the canonical's row
        // may be another writer's contribution, which a dedup does not destroy
        // (migration 115 section 4's rule).
        //
        // A RETRACTED row on either side (migration 184) changes that (rulings
        // R-79 / R-103: kept for audit, and it holds its key):
        // * a retracted duplicate copy is never dropped; it stays where it is;
        // * a live duplicate copy whose canonical holder is retracted is not
        //   dropped either (the holder counts for nothing, so dropping the copy
        //   would leave the evidence folded nowhere and recoverable only by an
        //   un-mark) and cannot move onto the held key: it is KEPT on the
        //   duplicate, as part 3 keeps a non-edge row, and reported.
        // The move below skips every row the canonical holds the key of, so
        // neither kind is moved.
        let dropped: Vec<serde_json::Value> = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             DELETE FROM mass_functions d
              WHERE d.claim_id = $2 AND d.slot_kind = 'edge' AND d.slot_id = ANY($3)
                AND d.retracted_at IS NULL
                AND EXISTS (
                    SELECT 1 FROM mass_functions c
                     WHERE c.claim_id = $1
                       AND c.slot_kind = 'edge' AND c.slot_id = d.slot_id
                       AND c.perspective_id IS NULL
                       AND c.frame_id = d.frame_id
                       AND c.source_agent_id IS NOT DISTINCT FROM d.source_agent_id
                       AND c.retracted_at IS NULL)
             RETURNING to_jsonb(d)"#,
        )
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(&retargeted_ids)
        .fetch_all(&mut *conn)
        .await?;
        dropped_duplicate_copies = dropped.len() as u64;
        deleted_rows.extend(dropped);
        kept_on_duplicate_by_retracted_holder = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             SELECT d.id FROM mass_functions d
              WHERE d.claim_id = $2 AND d.slot_kind = 'edge' AND d.slot_id = ANY($3)
                AND d.retracted_at IS NULL
                AND EXISTS (
                    SELECT 1 FROM mass_functions c
                     WHERE c.claim_id = $1
                       AND c.slot_kind = 'edge' AND c.slot_id = d.slot_id
                       AND c.perspective_id IS NULL
                       AND c.frame_id = d.frame_id
                       AND c.source_agent_id IS NOT DISTINCT FROM d.source_agent_id
                       AND c.retracted_at IS NOT NULL)
              ORDER BY d.id"#,
        )
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(&retargeted_ids)
        .fetch_all(&mut *conn)
        .await?;

        // The move keeps "a writer's contribution is the writer's" (migration
        // 114). Onto a PUBLIC canonical, a row keeps its owner and comes out
        // writer-owned whenever that owner is not the canonical's (so a later
        // insert on the canonical does not re-stamp it to the canonical's
        // owner); onto a group-private canonical it becomes the claim's own
        // row, as every derived row of a private claim is. A row whose key the
        // canonical holds (only the kept rows above remain so) is not moved:
        // the move would collide with the holder on the unique key (034, 267).
        // A retracted row the canonical does not hold moves with its edge, its
        // retraction intact (184's guards admit a move).
        let moved: Vec<MovedBba> = sqlx::query_as(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             WITH before AS (
                 SELECT b.id, b.owner_group_id, b.visibility::text AS visibility, b.writer_owned
                   FROM mass_functions b
                  WHERE b.claim_id = $2 AND b.slot_kind = 'edge' AND b.slot_id = ANY($3)
                    AND NOT EXISTS (
                        SELECT 1 FROM mass_functions c
                         WHERE c.claim_id = $1
                           AND c.slot_kind = 'edge' AND c.slot_id = b.slot_id
                           AND c.perspective_id IS NULL
                           AND c.frame_id = b.frame_id
                           AND c.source_agent_id IS NOT DISTINCT FROM b.source_agent_id))
             {MOVE_BBAS_ONTO_CANONICAL_SQL}"#
        ))
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(&retargeted_ids)
        .fetch_all(&mut *conn)
        .await?;
        moved_bbas = moved.len() as u64;
        moved_rows.extend(moved);
    }

    // ── Derived-record repair, part 3: POOL the duplicate's own inputs ────
    // Parts 1 and 2 move only EDGE-keyed BBAs, with their edges. The
    // duplicate's other BBAs -- its auto-wired creation row, assess rows,
    // agent BBAs (no edge slot, or a slot naming no edge) -- would otherwise
    // stay on a claim no reader folds (V-1), so the canonical would not count
    // evidence the duplicate had. They move under part 2's ownership rule
    // (migration 114). Three kinds stay on the duplicate, and are reported:
    //
    // * a row whose (frame, source agent, perspective, slot) key the canonical
    //   already holds with a LIVE row: the same source's view of the same
    //   proposition, which pooling would count twice; the canonical keeps its
    //   own and the duplicate's copy is KEPT (not dropped, unlike part 2's
    //   edge rule), so nothing is destroyed and an un-mark has nothing to
    //   restore. The same holds where the canonical's live row with that
    //   view sits on a `dedup_moved` slot (an earlier repair moved it there).
    //   Where the canonical's row at the key is RETRACTED and no live twin
    //   exists, a row with no perspective and no slot moves re-keyed on
    //   ('dedup_moved', dup) (`rekeyable` above, migration 372); any other
    //   stays, reported in `live_rows_left_on_duplicate`;
    // * a row already on a `dedup_moved` slot: never moved again (a chain
    //   D -> C -> E leaves D's row on C, where D's un-mark looks for it);
    // * an `attributed_v1` row: under atom-level belief those are re-derived
    //   by the attributor for the canonical, never moved;
    // * every row, when the canonical is a compound (above).
    //
    // The duplicate's `evidence` rows never move: they are its provenance, a
    // moved BBA keeps citing its row through `evidence_id`, and the canonical
    // reaches them through the identity edge.
    let mut pooled_bbas: Vec<Uuid> = Vec::new();
    // The re-key happens on the duplicate first (its key there, (dup, frame,
    // agent, -, 'dedup_moved', dup), is free: the row had no slot), so the
    // shared move below carries it to the canonical without colliding with
    // the retracted holder.
    let mut rekeyed_bbas: Vec<Uuid> = if rekeyable.is_empty() {
        Vec::new()
    } else {
        sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             UPDATE mass_functions mf
                SET slot_kind = 'dedup_moved', slot_id = $1
              WHERE mf.claim_id = $1 AND mf.id = ANY($2)
                AND mf.perspective_id IS NULL AND mf.slot_kind IS NULL
                AND mf.source_agent_id IS NOT NULL
                AND mf.retracted_at IS NULL
             RETURNING mf.id"#,
        )
        .bind(dup_uuid)
        .bind(&rekeyable)
        .fetch_all(&mut *conn)
        .await?
    };
    rekeyed_bbas.sort_unstable();
    let to_pool: Vec<Uuid> = poolable
        .iter()
        .chain(rekeyed_bbas.iter())
        .copied()
        .collect();
    if !to_pool.is_empty() {
        let mut pooled: Vec<MovedBba> = sqlx::query_as(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             WITH before AS (
                 SELECT b.id, b.owner_group_id, b.visibility::text AS visibility, b.writer_owned
                   FROM mass_functions b
                  WHERE b.claim_id = $2 AND b.id = ANY($3))
             {MOVE_BBAS_ONTO_CANONICAL_SQL}"#
        ))
        .bind(canon_uuid)
        .bind(dup_uuid)
        .bind(&to_pool)
        .fetch_all(&mut *conn)
        .await?;
        for m in &mut pooled {
            if rekeyed_bbas.binary_search(&m.id).is_ok() {
                m.rekeyed_from = Some(BbaKeyColumns {
                    perspective_id: None,
                    slot_kind: None,
                    slot_id: None,
                });
            }
        }
        pooled_bbas = pooled.iter().map(|m| m.id).collect();
        pooled_bbas.sort_unstable();
        moved_rows.extend(pooled);
    }
    let kept_on_duplicate: Vec<Uuid> = sqlx::query_scalar(&format!(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         SELECT mf.id FROM mass_functions mf
          WHERE mf.claim_id = $2
            AND (mf.slot_kind IS DISTINCT FROM 'edge'
                 OR NOT EXISTS (SELECT 1 FROM edges e WHERE e.id = mf.slot_id))
            AND ($3 OR NOT {poolable_sql} OR EXISTS ({CANONICAL_HOLDS_KEY_SQL})
                 OR EXISTS ({CANONICAL_HOLDS_LIVE_TWIN_SQL})
                 OR mf.slot_kind = 'dedup_moved')
          ORDER BY mf.id"#
    ))
    .bind(canon_uuid)
    .bind(dup_uuid)
    .bind(canonical_is_compound)
    .fetch_all(&mut *conn)
    .await?;

    // Outgoing edges are re-sourced at `canonical`. Their BBAs live on the
    // far end and are unmoved, but their *content* was frozen from `dup`'s
    // interval at wire time, so they now misattribute. They cannot be fixed
    // by recombination -- the caller re-derives them (see
    // `DedupRepair::resourced_edges`).
    let resourced_rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "UPDATE edges SET source_id = $1 \
         WHERE source_id = $2 AND source_type = 'claim' \
           AND lower(relationship) <> 'supersedes' \
           AND valid_to IS NULL \
           -- Retracted edges do NOT migrate. A withdrawn assertion was made
           -- ABOUT the duplicate; re-pointing it at the canonical claim would
           -- rewrite history, and it would also leave two rows for the same
           -- pair (one live, one retracted) where callers expect one.
           AND NOT (target_type = 'claim' AND target_id = $1) \
           AND NOT (relationship = ANY($3)) \
           AND NOT (relationship = 'same_as' AND properties ? 'dedup') \
           -- Execution records stay on the claim that was executed.
           AND NOT (target_type = ANY($4)) \
           AND NOT (relationship = ANY($6)) \
           AND NOT (target_type = 'claim' \
                    AND EXISTS (SELECT 1 FROM claims r \
                                 WHERE r.id = edges.target_id AND r.labels && $5)) \
         RETURNING id, target_id, relationship, target_type",
    )
    .bind(canon_uuid)
    .bind(dup_uuid)
    .bind(&frozen)
    .bind(&execution_records)
    .bind(&record_labels)
    .bind(&record_relationships)
    .fetch_all(&mut *conn)
    .await?;
    let resourced_rows_ids: Vec<Uuid> = resourced_rows.iter().map(|r| r.0).collect();
    record_moved_steps(&mut *conn, &steps, canon_uuid).await?;

    // The BP factor graph (backlog ddb231b7). The act's retirement of the
    // duplicate deleted every factor naming it (`claims_deactivate_factors`),
    // and the two re-points above are UPDATEs, which `edges_auto_factor`
    // (INSERT only) never sees: without this, belief propagation never sees
    // an edge the canonical inherited. Mint each moved edge's factor as the
    // trigger would now, and only those (an existing `(type, pair)` slot on
    // the canonical is kept, as the trigger's ON CONFLICT keeps it). The
    // un-mark's stale-factor DELETE removes these again by `source_edge_id`.
    let moved_edges: Vec<Uuid> = retargeted_ids
        .iter()
        .chain(resourced_rows_ids.iter())
        .copied()
        .collect();
    //
    // The slots it mints are recorded, with the canonical's own edges that
    // map to one of them and had no factor there (something had removed it),
    // so the un-mark that frees such a slot leaves those edges as the mark
    // found them (backlog 5272d890).
    let mut minted_factor_slots: Vec<String> = Vec::new();
    let mut slot_edges_without_factor: Vec<Uuid> = Vec::new();
    if !moved_edges.is_empty() {
        minted_factor_slots = sqlx::query_scalar(&format!(
            "{REGENERATE_EDGE_FACTORS_SQL} \
             RETURNING factor_type || ':' || array_to_string(variable_ids, ',')"
        ))
        .bind(canon_uuid)
        .bind(canon_uuid)
        .bind(Vec::<String>::new())
        .bind(Some(&moved_edges))
        .bind(Vec::<Uuid>::new())
        .fetch_all(&mut *conn)
        .await?;
        minted_factor_slots.sort_unstable();
        if !minted_factor_slots.is_empty() {
            slot_edges_without_factor = sqlx::query_scalar(
                r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
                 SELECT e.id FROM edges e
                  CROSS JOIN LATERAL edge_to_factor_type(e.relationship) ft
                  WHERE e.source_type = 'claim' AND e.target_type = 'claim'
                    AND (e.source_id = $1 OR e.target_id = $1)
                    AND NOT (e.id = ANY($2))
                    AND ft.factor_type IS NOT NULL
                    AND (ft.factor_type || ':' || array_to_string(
                           CASE WHEN e.source_id < e.target_id
                                THEN ARRAY[e.source_id, e.target_id]
                                ELSE ARRAY[e.target_id, e.source_id] END, ',')) = ANY($3)
                  ORDER BY e.id"#,
            )
            .bind(canon_uuid)
            .bind(&moved_edges)
            .bind(&minted_factor_slots)
            .fetch_all(&mut *conn)
            .await?;
        }
    }
    let resourced_edges: Vec<(Uuid, Uuid, String)> = resourced_rows
        .into_iter()
        .filter(|(_, _, _, target_type)| target_type == "claim")
        .map(|(id, target_id, relationship, _)| (id, target_id, relationship))
        .collect();

    let deleted_edge_ids_for_revert = deleted_edge_ids.clone();
    // The collision guards stamped `valid_to = now()`, the transaction's time.
    let retracted_at: Option<chrono::DateTime<chrono::Utc>> = if deleted_edge_ids.is_empty() {
        None
    } else {
        Some(
            sqlx::query_scalar("SELECT now()")
                .fetch_one(&mut *conn)
                .await?,
        )
    };
    let retargeted_for_revert = retargeted_ids.clone();
    let resourced_for_revert: Vec<Uuid> = resourced_rows_ids;
    let edge_tenancy: Vec<EdgeTenancy> = edge_tenancy_before
        .into_iter()
        .filter(|t| retargeted_for_revert.contains(&t.id) || resourced_for_revert.contains(&t.id))
        .collect();

    // Claims whose cached scalars no longer match their BBA set: the two
    // dedup endpoints, plus every third claim that lost a BBA above.
    let mut stale_claims = vec![canon_uuid, dup_uuid];
    for (_, target) in &deleted_edges {
        if !stale_claims.contains(target) {
            stale_claims.push(*target);
        }
    }

    Ok(DedupRepair {
        stale_claims,
        resourced_edges,
        deleted_bbas,
        moved_bbas,
        retracted_edges: deleted_edge_ids,
        retargeted_edges: retargeted_ids,
        dropped_duplicate_copies,
        skipped_false_bindings,
        pooled_bbas,
        kept_on_duplicate,
        kept_on_duplicate_by_retracted_holder,
        rekeyed_bbas,
        live_rows_left_on_duplicate,
        canonical_is_compound,
        compound_duplicate,
        is_reversal: false,
        revert: DedupRevert {
            identity_edge,
            retracted_edges: deleted_edge_ids_for_revert,
            retracted_at,
            retargeted_edges: retargeted_for_revert,
            resourced_edges: resourced_for_revert,
            edge_tenancy,
            moved_bbas: moved_rows,
            deleted_bbas: deleted_rows,
            copied_frames,
            canonical_frame_inputs,
            minted_factor_slots,
            slot_edges_without_factor,
        },
    })
}

/// The tail of both BBA moves onto the canonical (`$1`) in the dedup repair:
/// the UPDATE over a `before` CTE of the rows to move (`id`, and their
/// tenancy before the move), returning that before-state for the revert
/// record. The move keeps migration 114's "a writer's contribution is the
/// writer's" rule.
const MOVE_BBAS_ONTO_CANONICAL_SQL: &str = "\
     UPDATE mass_functions mf
        SET claim_id       = c.id,
            owner_group_id = CASE WHEN c.visibility = 'public' THEN mf.owner_group_id
                                  ELSE c.owner_group_id END,
            visibility     = c.visibility,
            writer_owned   = CASE
                               WHEN c.visibility IS DISTINCT FROM 'public' THEN false
                               WHEN mf.owner_group_id IS DISTINCT FROM c.owner_group_id
                                    THEN true
                               ELSE mf.writer_owned END
       FROM claims c, before b
      WHERE c.id = $1 AND mf.id = b.id
     RETURNING b.id, b.owner_group_id, b.visibility, b.writer_owned";

/// A declared edge a reversal moved back, and the declaration it gets again.
type MovedDeclaredEdge = (crate::DeclaredEdge, Vec<Uuid>);

/// Settle the declared edges [`reverse_marked_duplicate`] moved back, in its
/// transaction. An edge the write does not reach fails the reversal.
async fn settle_moved_edges(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    moved: &[MovedDeclaredEdge],
) -> Result<(), DbError> {
    for (edge, declared) in moved {
        edge.settle(&mut *conn, viewer, declared).await?;
    }
    Ok(())
}

/// The reversal of a dedup repair, unchecked: the callers establish the
/// privilege, own the transaction, and settle the declared edges it moved back
/// ([`settle_moved_edges`]), which it returns with their declarations. See
/// [`ClaimRepository::reverse_marked_duplicate_conn`].
async fn reverse_marked_duplicate(
    conn: &mut sqlx::PgConnection,
    dup_uuid: Uuid,
    canonical_chain: &[Uuid],
    record: &DedupRevert,
) -> Result<(DedupReversal, Vec<MovedDeclaredEdge>), DbError> {
    // The recorded canonical (where the repair bound frames) and the current
    // one (whose BP factor slots the un-mark frees); a repaired row is taken
    // back from wherever along the chain it now is.
    let (Some(&canon_uuid), Some(&head_uuid)) = (canonical_chain.first(), canonical_chain.last())
    else {
        return Err(DbError::InvalidData {
            reason: "reverse_marked_duplicate: an empty canonical chain".into(),
        });
    };
    let chain: Vec<Uuid> = canonical_chain.to_vec();
    // The re-target back below can move a workflow's `executes` edge onto the
    // duplicate's step lineage: serialize with an `evolve_step` of it.
    let of_the_mark = [chain.as_slice(), &[dup_uuid]].concat();
    crate::repos::edge::EdgeRepository::lock_plans_of_links_conn(&mut *conn, &of_the_mark).await?;
    lock_repoint_destination(&mut *conn, dup_uuid).await?;
    let mut out = DedupReversal::default();
    let mut drifted: Vec<Uuid> = Vec::new();
    let note_drift = |asked: &[Uuid], done: &[Uuid], drifted: &mut Vec<Uuid>| {
        drifted.extend(asked.iter().filter(|id| !done.contains(id)).copied());
    };

    // What a DECLARED edge's reversal cannot settle is a refusal of the state:
    // the record, or the edge, no longer says why it is as private as it is.
    let unsettled = |why: String| DbError::Refused {
        kind: crate::RefusalKind::State,
        message: format!(
            "{}{why}; nothing was changed",
            crate::UNSETTLED_EDGE_REFUSAL
        ),
    };
    let recorded_tenancy = |id: Uuid| record.edge_tenancy.iter().find(|t| t.id == id);
    // Asked before the edges move back, while the canonical is still an
    // endpoint and explains the group the mark's re-point gave them.
    crate::repos::edge::EdgeRepository::lock_claims_of_links_conn(&mut *conn, &of_the_mark).await?;
    let on_canonical: Vec<Uuid> = sqlx::query_scalar(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         SELECT id FROM edges
          WHERE valid_to IS NULL
            AND ((id = ANY($2) AND source_id = ANY($1) AND source_type = 'claim')
                 OR (id = ANY($3) AND target_id = ANY($1) AND target_type = 'claim'))
          ORDER BY id FOR UPDATE"#,
    )
    .bind(&chain)
    .bind(&record.resourced_edges)
    .bind(&record.retargeted_edges)
    .fetch_all(&mut *conn)
    .await?;
    for edge in crate::DeclaredEdge::fetch(&mut *conn, &on_canonical).await? {
        // A group the edge had before the mark too is no narrowing since: the
        // record is asked for its origin below, with the duplicate an endpoint
        // again (an older record does not say it was the duplicate's).
        let mut known = crate::EdgeOrigin::default();
        if let Some(before) = recorded_tenancy(edge.id) {
            known = before.origin().unwrap_or_default();
            known.endpoints.extend(before.groups());
        }
        edge.explained(Some(&known)).map_err(unsettled)?;
    }

    // Edges first, so the BBAs below go back beside the edges they are keyed
    // to. Only an edge still in force and still on the canonical moves.
    let resourced: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         UPDATE edges SET source_id = $2
          WHERE id = ANY($3) AND source_id = ANY($1) AND source_type = 'claim' AND valid_to IS NULL
         RETURNING id, target_id, relationship, target_type"#,
    )
    .bind(&chain)
    .bind(dup_uuid)
    .bind(&record.resourced_edges)
    .fetch_all(&mut *conn)
    .await?;
    let resourced_ids: Vec<Uuid> = resourced.iter().map(|r| r.0).collect();
    note_drift(&record.resourced_edges, &resourced_ids, &mut drifted);
    out.resourced_back = resourced
        .into_iter()
        .filter(|(_, _, _, tt)| tt == "claim")
        .map(|(id, target, rel, _)| (id, target, rel))
        .collect();

    out.retargeted_back = sqlx::query_scalar(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         UPDATE edges SET target_id = $2
          WHERE id = ANY($3) AND target_id = ANY($1) AND target_type = 'claim' AND valid_to IS NULL
         RETURNING id"#,
    )
    .bind(&chain)
    .bind(dup_uuid)
    .bind(&record.retargeted_edges)
    .fetch_all(&mut *conn)
    .await?;
    let done = out.retargeted_back.clone();
    note_drift(&record.retargeted_edges, &done, &mut drifted);

    // The re-pointed edges take back the tenancy they had where the trigger
    // cannot derive it: re-pointed onto a private canonical it re-stamped them
    // private, and re-pointed back onto two PUBLIC endpoints its no-widening
    // arm keeps them so. Only that case is restored. With either endpoint
    // non-public the re-point has already given the edge its endpoints' meet
    // as they are NOW, and a recorded tenancy could only be wider.
    let repointed: Vec<Uuid> = out
        .retargeted_back
        .iter()
        .copied()
        .chain(out.resourced_back.iter().map(|(id, _, _)| *id))
        .collect();
    // A DECLARED edge takes back its declaration instead, and the tuple it and
    // the endpoints give now (`crate::DeclaredEdge`), whatever their tenancy
    // and whatever the type of its other end. Decided here; the caller settles
    // them, with its viewer, in this transaction (`settle_moved_edges`).
    let moved_edges: Vec<Uuid> = out
        .retargeted_back
        .iter()
        .chain(&resourced_ids)
        .copied()
        .collect();
    let mut declared_edges: Vec<Uuid> = Vec::new();
    let mut settle = Vec::new();
    for edge in crate::DeclaredEdge::fetch(&mut *conn, &moved_edges).await? {
        declared_edges.push(edge.id);
        if let Some(before) = recorded_tenancy(edge.id) {
            let declared = edge
                .restored(&before.groups(), before.origin().as_ref())
                .map_err(unsettled)?;
            settle.push((edge, declared));
        }
    }
    if !repointed.is_empty() && !record.edge_tenancy.is_empty() {
        let tenancy =
            serde_json::to_value(&record.edge_tenancy).map_err(|e| DbError::InvalidData {
                reason: format!("revert record: {e}"),
            })?;
        sqlx::query(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             UPDATE edges e
                SET owner_group_id = r.owner_group_id,
                    visibility = r.visibility,
                    co_owner_group_id = r.co_owner_group_id
               FROM jsonb_to_recordset($1)
                    AS r(id uuid, owner_group_id uuid, visibility text, co_owner_group_id uuid)
              WHERE e.id = r.id AND e.id = ANY($2) AND e.id <> ALL($3)
                AND e.source_type = 'claim' AND e.target_type = 'claim'
                AND EXISTS (SELECT 1 FROM claims s
                             WHERE s.id = e.source_id AND s.visibility::text = 'public')
                AND EXISTS (SELECT 1 FROM claims t
                             WHERE t.id = e.target_id AND t.visibility::text = 'public')
                AND (e.owner_group_id, e.visibility::text, e.co_owner_group_id)
                    IS DISTINCT FROM (r.owner_group_id, r.visibility, r.co_owner_group_id)"#,
        )
        .bind(&tenancy)
        .bind(&repointed)
        .bind(&declared_edges)
        .execute(&mut *conn)
        .await?;
    }

    // Only an edge still retracted BY THE REPAIR (its exact stamp) and still
    // touching the duplicate comes back; any other retraction is a later
    // decision this un-mark has no record of.
    out.unretracted_edges = match record.retracted_at {
        Some(at) => {
            sqlx::query_scalar(
                r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
                 UPDATE edges SET valid_to = NULL
                  WHERE id = ANY($1) AND valid_to = $2
                    AND (source_id = $3 OR target_id = $3)
                 RETURNING id"#,
            )
            .bind(&record.retracted_edges)
            .bind(at)
            .bind(dup_uuid)
            .fetch_all(&mut *conn)
            .await?
        }
        None => Vec::new(),
    };
    let done = out.unretracted_edges.clone();
    note_drift(&record.retracted_edges, &done, &mut drifted);

    // The BP factor graph. Retiring the duplicate deleted every factor naming
    // it (`claims_deactivate_factors`), and the edges came back above by
    // UPDATE, which `edges_auto_factor` (INSERT only) never sees. A factor
    // keyed to an edge just moved back off the canonical names the canonical
    // (one an earlier un-mark in a chain minted there) and is stale; it goes
    // first, and the `(type, pair)` slots it held on the canonical are kept.
    // Then the duplicate's edges are re-minted, and on the canonical only
    // those freed slots: the un-mark leaves every other canonical factor as
    // it found it. Two statements, not one data-modifying CTE: in one
    // statement the INSERT's ON CONFLICT would still see the rows being
    // deleted and leave the freed slot empty.
    let moved_back: Vec<String> = out
        .retargeted_back
        .iter()
        .copied()
        .chain(out.resourced_back.iter().map(|(id, _, _)| *id))
        .map(|id| id.to_string())
        .collect();
    let freed_slots: Vec<String> = if moved_back.is_empty() {
        Vec::new()
    } else {
        sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             DELETE FROM factors f
              WHERE f.variable_ids @> ARRAY[$1]::uuid[]
                AND f.properties->>'source_edge_id' = ANY($2)
             RETURNING f.factor_type || ':' || array_to_string(f.variable_ids, ',')"#,
        )
        .bind(head_uuid)
        .bind(&moved_back)
        .fetch_all(&mut *conn)
        .await?
    };
    // A freed slot is not re-filled from a canonical edge the mark found in it
    // without a factor (`slot_edges_without_factor`, backlog 5272d890): the
    // mark minted into an empty slot, and the round trip leaves it empty for
    // that edge. A canonical edge that came since does get it.
    sqlx::query(REGENERATE_EDGE_FACTORS_SQL)
        .bind(dup_uuid)
        .bind(head_uuid)
        .bind(&freed_slots)
        .bind(None::<Vec<Uuid>>)
        .bind(&record.slot_edges_without_factor)
        .execute(&mut *conn)
        .await?;

    // BBAs moved onto the canonical go back with their old tenancy while the
    // duplicate is still public (its audience then is what it was); on a
    // duplicate that has since gone non-public a row becomes the claim's own,
    // as every derived row of a private claim is, and is never left public. A
    // returning input's slot on the duplicate may since hold the duplicate's
    // re-derived CACHED combination (the cascade recomputed it); that row is
    // derived and is cleared so the input can return. Any other occupant of
    // the slot is a later write: the row stays where it is (drifted). So is a
    // RETRACTED cached row (migration 184): it is kept for audit and holds its
    // key (rulings R-79, R-103), so the input it blocks is reported drifted.
    //
    // A row the repair RE-KEYED onto the canonical's ('dedup_moved', dup)
    // slot (`MovedBba::rekeyed_from`, migration 372, backlog f592b351) goes
    // back to the key it had on the duplicate, and both tests above read
    // that key; it returns only while it is still on that dedup slot.
    let moved_ids: Vec<Uuid> = record.moved_bbas.iter().map(|m| m.id).collect();
    let moved_json =
        serde_json::to_value(&record.moved_bbas).map_err(|e| DbError::InvalidData {
            reason: format!("revert record: {e}"),
        })?;
    if !moved_ids.is_empty() {
        out.cleared_cached_rows = sqlx::query(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             DELETE FROM mass_functions k
              USING mass_functions m,
                    jsonb_to_recordset($3) AS r(id uuid, rekeyed_from jsonb)
              WHERE k.claim_id = $2 AND {} AND k.retracted_at IS NULL
                AND m.id = r.id AND m.claim_id = ANY($1)
                AND m.frame_id = k.frame_id
                AND m.source_agent_id IS NOT DISTINCT FROM k.source_agent_id
                AND (CASE WHEN r.rekeyed_from IS NULL THEN m.perspective_id
                          ELSE (r.rekeyed_from->>'perspective_id')::uuid END,
                     CASE WHEN r.rekeyed_from IS NULL THEN m.slot_kind
                          ELSE r.rekeyed_from->>'slot_kind' END,
                     CASE WHEN r.rekeyed_from IS NULL THEN m.slot_id
                          ELSE (r.rekeyed_from->>'slot_id')::uuid END)
                    IS NOT DISTINCT FROM (k.perspective_id, k.slot_kind, k.slot_id)"#,
            crate::repos::mass_function::cached_combination_predicate("k.")
        ))
        .bind(&chain)
        .bind(dup_uuid)
        .bind(&moved_json)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        out.returned_bbas = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             UPDATE mass_functions mf
                SET claim_id = $2,
                    owner_group_id = CASE WHEN d.visibility::text = 'public'
                                          THEN r.owner_group_id ELSE d.owner_group_id END,
                    visibility = CASE WHEN d.visibility::text = 'public'
                                      THEN r.visibility ELSE d.visibility END,
                    writer_owned = CASE WHEN d.visibility::text = 'public'
                                        THEN r.writer_owned ELSE false END,
                    perspective_id = CASE WHEN r.rekeyed_from IS NULL THEN mf.perspective_id
                                          ELSE (r.rekeyed_from->>'perspective_id')::uuid END,
                    slot_kind = CASE WHEN r.rekeyed_from IS NULL THEN mf.slot_kind
                                     ELSE r.rekeyed_from->>'slot_kind' END,
                    slot_id = CASE WHEN r.rekeyed_from IS NULL THEN mf.slot_id
                                   ELSE (r.rekeyed_from->>'slot_id')::uuid END
               FROM jsonb_to_recordset($3)
                    AS r(id uuid, owner_group_id uuid, visibility text, writer_owned boolean,
                         rekeyed_from jsonb),
                    claims d
              WHERE d.id = $2 AND mf.id = r.id AND mf.claim_id = ANY($1)
                AND (r.rekeyed_from IS NULL
                     OR (mf.slot_kind = 'dedup_moved' AND mf.slot_id = $2))
                AND NOT EXISTS (SELECT 1 FROM mass_functions k
                                 WHERE k.claim_id = $2 AND k.frame_id = mf.frame_id
                                   AND k.source_agent_id IS NOT DISTINCT FROM mf.source_agent_id
                                   AND (k.perspective_id, k.slot_kind, k.slot_id)
                                       IS NOT DISTINCT FROM
                                       (CASE WHEN r.rekeyed_from IS NULL THEN mf.perspective_id
                                             ELSE (r.rekeyed_from->>'perspective_id')::uuid END,
                                        CASE WHEN r.rekeyed_from IS NULL THEN mf.slot_kind
                                             ELSE r.rekeyed_from->>'slot_kind' END,
                                        CASE WHEN r.rekeyed_from IS NULL THEN mf.slot_id
                                             ELSE (r.rekeyed_from->>'slot_id')::uuid END))
             RETURNING mf.id"#,
        )
        .bind(&chain)
        .bind(dup_uuid)
        .bind(&moved_json)
        .fetch_all(&mut *conn)
        .await?;
        let done = out.returned_bbas.clone();
        note_drift(&moved_ids, &done, &mut drifted);
    }

    // BBAs the repair deleted come back whole (same id, same tenancy), but
    // only beside an edge that is in force again: every one of them is keyed
    // to an edge, and a BBA on a retracted edge is exactly the orphan the
    // repair exists to prevent. One whose id or key is taken again is a later
    // write's and is skipped (`ON CONFLICT DO NOTHING`, no conflict target, so
    // a key a RETRACTED row holds is skipped too and its row reported
    // drifted; the retracted row is not touched).
    if !record.deleted_bbas.is_empty() {
        // A record written before migration 267 names the edge in
        // `perspective_id`; it is restored onto the edge's slot.
        let deleted = serde_json::Value::Array(
            record
                .deleted_bbas
                .iter()
                .cloned()
                .map(crate::repos::mass_function::edge_bba_record_on_slot)
                .collect(),
        );
        let asked: Vec<Uuid> = record
            .deleted_bbas
            .iter()
            .filter_map(|r| {
                r.get("id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
            })
            .collect();
        out.restored_bbas = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             INSERT INTO mass_functions
             SELECT r.* FROM jsonb_populate_recordset(NULL::mass_functions, $1) r
              WHERE r.slot_kind = 'edge'
                AND EXISTS (SELECT 1 FROM edges e
                             WHERE e.id = r.slot_id AND e.valid_to IS NULL)
                -- Every row the record names must still be insertable: its
                -- claim, frame, perspective (none, on an edge slot), agent
                -- and evidence still exist. One that is not is reported
                -- drifted, never fatal.
                AND EXISTS (SELECT 1 FROM claims c WHERE c.id = r.claim_id)
                AND EXISTS (SELECT 1 FROM frames f WHERE f.id = r.frame_id)
                AND (r.perspective_id IS NULL
                     OR EXISTS (SELECT 1 FROM perspectives p WHERE p.id = r.perspective_id))
                AND (r.source_agent_id IS NULL
                     OR EXISTS (SELECT 1 FROM agents a WHERE a.id = r.source_agent_id))
                AND (r.evidence_id IS NULL
                     OR EXISTS (SELECT 1 FROM evidence ev WHERE ev.id = r.evidence_id))
             ON CONFLICT DO NOTHING
             RETURNING id"#,
        )
        .bind(&deleted)
        .fetch_all(&mut *conn)
        .await?;
        // An INSERT re-derives tenancy from the claim (migrations 070, 114);
        // the restored row takes back what it had while its claim is still
        // public, and otherwise keeps the claim's own (never a public row on a
        // claim that went private since).
        sqlx::query(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             UPDATE mass_functions mf
                SET owner_group_id = r.owner_group_id,
                    visibility = r.visibility,
                    writer_owned = r.writer_owned
               FROM jsonb_populate_recordset(NULL::mass_functions, $1) r, claims c
              WHERE mf.id = r.id AND mf.id = ANY($2)
                AND c.id = mf.claim_id AND c.visibility::text = 'public'
                AND (mf.owner_group_id, mf.visibility, mf.writer_owned)
                    IS DISTINCT FROM (r.owner_group_id, r.visibility, r.writer_owned)"#,
        )
        .bind(&deleted)
        .bind(&out.restored_bbas)
        .execute(&mut *conn)
        .await?;
        let done = out.restored_bbas.clone();
        note_drift(&asked, &done, &mut drifted);
    }

    // The frame bindings the repair added go, unless the canonical has since
    // gained an input on that frame (one it did not hold when it was bound and
    // that is not on its way back to the duplicate above). On a NOSUPERUSER
    // maintenance login this DELETE needs migration 247's grant.
    if !record.copied_frames.is_empty() {
        out.unbound_frames = sqlx::query_scalar(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             DELETE FROM claim_frames cf
              WHERE cf.claim_id = $1 AND cf.frame_id = ANY($2)
                AND NOT EXISTS (SELECT 1 FROM mass_functions mf
                                 WHERE mf.claim_id = $1 AND mf.frame_id = cf.frame_id
                                   AND NOT {}
                                   AND NOT (mf.id = ANY($3)))
             RETURNING cf.frame_id"#,
            crate::repos::mass_function::cached_combination_predicate("mf.")
        ))
        .bind(canon_uuid)
        .bind(&record.copied_frames)
        .bind(&record.canonical_frame_inputs)
        .fetch_all(&mut *conn)
        .await?;
        let done = out.unbound_frames.clone();
        note_drift(&record.copied_frames, &done, &mut drifted);
    }

    // Claims whose BBA set changed: the duplicate, every claim of the chain,
    // and every far-end claim a restored BBA landed on.
    let mut stale = vec![dup_uuid];
    for c in &chain {
        if !stale.contains(c) {
            stale.push(*c);
        }
    }
    if !out.restored_bbas.is_empty() {
        let targets: Vec<Uuid> = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
             SELECT DISTINCT claim_id FROM mass_functions WHERE id = ANY($1)"#,
        )
        .bind(&out.restored_bbas)
        .fetch_all(&mut *conn)
        .await?;
        for t in targets {
            if !stale.contains(&t) {
                stale.push(t);
            }
        }
    }
    out.stale_claims = stale;
    drifted.sort_unstable();
    drifted.dedup();
    out.drifted = drifted;
    Ok((out, settle))
}

/// A BBA on the duplicate (`mf`) that part 3 of the dedup repair pools: not
/// keyed to any edge (those follow their edge, or stay with it), not an
/// `attributed_v1` row, and not a cached combination (the duplicate's own fold
/// of its inputs; folded again on the canonical it would count them twice),
/// and not wider-reaching on the canonical (`$1`) than it is now: a public row
/// pools anywhere, a group's row only onto a non-public canonical of the same
/// group. Otherwise the move would disclose the group's assessment and fold it
/// into a belief a wider audience reads (migration 114's move rule makes a row
/// on a public canonical public). Fully parenthesized: it is spliced after a
/// `NOT`.
fn poolable_bba_sql() -> String {
    format!(
        "((mf.slot_kind IS DISTINCT FROM 'edge' \
           OR NOT EXISTS (SELECT 1 FROM edges e WHERE e.id = mf.slot_id)) \
          AND mf.combination_method IS DISTINCT FROM 'attributed_v1' \
          AND NOT {} \
          AND (mf.visibility::text = 'public' \
               OR EXISTS (SELECT 1 FROM claims k \
                           WHERE k.id = $1 AND k.visibility::text <> 'public' \
                             AND k.owner_group_id = mf.owner_group_id)))",
        crate::repos::mass_function::cached_combination_predicate("mf.")
    )
}

/// The canonical (`$1`) already holds a row, LIVE or RETRACTED, under the
/// duplicate row `mf`'s `mass_functions_unique_per_key` key (migrations 034,
/// 267): the key is taken, so `mf` cannot move there at its own key.
const CANONICAL_HOLDS_KEY_SQL: &str = "SELECT 1 FROM mass_functions k \
      WHERE k.claim_id = $1 AND k.frame_id = mf.frame_id \
        AND k.source_agent_id IS NOT DISTINCT FROM mf.source_agent_id \
        AND k.perspective_id IS NOT DISTINCT FROM mf.perspective_id \
        AND k.slot_kind IS NOT DISTINCT FROM mf.slot_kind \
        AND k.slot_id IS NOT DISTINCT FROM mf.slot_id";

/// The canonical (`$1`) already holds a LIVE row with the duplicate row
/// `mf`'s view (backlog f592b351): the canonical already counts that source's
/// view, so `mf` stays. Either a live row at `mf`'s own key, or, when `mf` is
/// an unslotted row with no perspective (or one on a `dedup_moved` slot,
/// which every reader folds as unslotted), a live row of the same source and
/// frame with no perspective whose slot is none or `dedup_moved`: the set
/// migration 372's `mass_functions_one_live_unslotted_per_source` keeps to
/// one row. A key the canonical holds only with a retracted row counts
/// nothing there, and the repair re-keys the duplicate's row past it.
const CANONICAL_HOLDS_LIVE_TWIN_SQL: &str = "SELECT 1 FROM mass_functions k \
      WHERE k.claim_id = $1 AND k.frame_id = mf.frame_id \
        AND k.source_agent_id IS NOT DISTINCT FROM mf.source_agent_id \
        AND k.retracted_at IS NULL \
        AND ((k.perspective_id IS NOT DISTINCT FROM mf.perspective_id \
              AND k.slot_kind IS NOT DISTINCT FROM mf.slot_kind \
              AND k.slot_id IS NOT DISTINCT FROM mf.slot_id) \
             OR (mf.perspective_id IS NULL AND k.perspective_id IS NULL \
                 AND (mf.slot_kind IS NULL OR mf.slot_kind = 'dedup_moved') \
                 AND (k.slot_kind IS NULL OR k.slot_kind = 'dedup_moved')))";
