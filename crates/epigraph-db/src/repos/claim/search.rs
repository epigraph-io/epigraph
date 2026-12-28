//! `ClaimRepository`'s hybrid (dense plus lexical) search family: the
//! `search_hybrid_scoped*` entry points and the page query they share,
//! `search_hybrid_page_conn`, with its row type and the candidate counts it
//! reports. `rag_hybrid_context` and the dense-only and lexical-only searches
//! stay in `mod.rs`.

use super::*;
use sqlx::Row as _;

/// One row of the hybrid statement in
/// [`ClaimRepository::search_hybrid_scoped_since_in_theme_conn`]: the page's
/// hit columns, NULL on the single row an empty page still returns, plus the
/// dense leg's size, which the statement reports on every row so the
/// exact-retry decision never depends on the fused page being non-empty.
#[derive(Debug, sqlx::FromRow)]
struct HybridPageRow {
    dense_count: i64,
    matched_count: i64,
    pool_saturated: bool,
    claim_id: Option<Uuid>,
    rrf_score: Option<f64>,
    dense_similarity: Option<f64>,
    in_lexical: Option<bool>,
}

impl HybridPageRow {
    fn into_hit(self) -> Option<HybridHit> {
        Some(HybridHit {
            claim_id: self.claim_id?,
            rrf_score: self.rrf_score?,
            dense_similarity: self.dense_similarity,
            in_lexical: self.in_lexical?,
        })
    }
}

/// The fused candidate pool of one hybrid search, counted before the page cut.
///
/// A candidate is well matched when it is in the lexical leg (its text matches
/// the query) or its dense similarity is at least the caller's floor. A NaN
/// similarity (a zero-norm embedding, which only the exact retry reaches) is
/// below every floor, as it is in Rust; Postgres alone would order NaN above
/// every number and count it. Both legs are capped at `candidate_pool`, so `matched` is at most twice the pool; it
/// counts only rows the viewer can read (both legs carry the visibility
/// splice), so it discloses nothing the hits do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridCandidates {
    /// Well-matched rows in the fused pool (dense leg union lexical leg).
    pub matched: i64,
    /// `true` when well-matched rows may be missing from the count, so that
    /// `matched` is a lower bound: the lexical leg is full, or the dense leg
    /// is full and even its farthest row clears the floor, or the dense leg's
    /// exact retry timed out and the count comes from the iterative first
    /// pass, which `hnsw.max_scan_tuples` may have cut short (backlog
    /// 28b79b1e). `false` means `matched` is every well-matched row the search
    /// could return.
    pub pool_saturated: bool,
}

impl HybridCandidates {
    /// The pool counts of one executed hybrid statement: `first_row` is any
    /// row of its result (every row, including the one NULL row of an empty
    /// page, carries the same counts), and `dense_retry_fell_back` is `true`
    /// when the exact retry ran and timed out, so the rows are the short first
    /// pass's. A fallen-back dense leg is truncated by construction, so the
    /// count is a lower bound whatever the statement itself reported.
    fn from_statement(first_row: Option<&HybridPageRow>, dense_retry_fell_back: bool) -> Self {
        let (matched, sql_saturated) =
            first_row.map_or((0, false), |r| (r.matched_count, r.pool_saturated));
        Self {
            matched,
            pool_saturated: sql_saturated || dense_retry_fell_back,
        }
    }
}

/// One page of [`ClaimRepository::search_by_embedding_page_conn`], the
/// dense-only kNN.
#[derive(Debug, Clone)]
pub struct EmbeddingPage {
    /// Nearest first.
    pub hits: Vec<ClaimEmbeddingHit>,
    /// The first pass came back short and the exact retry timed out, so rows
    /// may be missing from `hits`.
    pub exact_retry_timed_out: bool,
}

impl EmbeddingPage {
    /// The page read as a candidate pool of `candidate_pool` rows, counted by
    /// the dense-leg rule of [`HybridCandidates`]; there is no lexical leg. A
    /// row is well matched when its similarity is at least
    /// `match_min_similarity`, which NaN never is. `candidate_pool` must be the
    /// `limit` the page was fetched with.
    #[must_use]
    pub fn candidates(&self, candidate_pool: i64, match_min_similarity: f64) -> HybridCandidates {
        let matched = self
            .hits
            .iter()
            .filter(|h| h.similarity >= match_min_similarity)
            .count();
        let full = self.hits.len() as i64 >= candidate_pool;
        HybridCandidates {
            matched: matched as i64,
            pool_saturated: (full && matched == self.hits.len()) || self.exact_retry_timed_out,
        }
    }
}

/// What tells an operator, and a comparison, which claim one is.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ClaimBrief {
    pub claim_id: uuid::Uuid,
    /// Its author.
    pub agent_id: uuid::Uuid,
    /// BLAKE3 of its content, in hex.
    pub content_hash: String,
    /// The first line of its content, up to 200 characters.
    pub first_line: String,
    /// `candidate` (it waits for review) or `rejected` (migration 417); absent
    /// for a committed claim. Neither of the two stands for anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// A claim that names a git commit, see
/// [`ClaimRepository::claims_naming_commits`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CommitNamingClaim {
    #[serde(flatten)]
    pub claim: ClaimBrief,
    /// False once it was retracted or replaced.
    pub is_current: bool,
    /// The current claim that a claim which is not current was replaced by, in
    /// one step or several: its revision, or the claim it was folded into as a
    /// duplicate or in a merge. `None` for a retraction, and for a replacement
    /// that the caller does not write.
    pub replaced_by: Option<ClaimBrief>,
    /// Whether its own retirement record says it was replaced, not retracted.
    /// With no `replaced_by`, that is all the caller is told: neither which
    /// claim replaced it nor whether that one is current.
    pub replaced: bool,
}

impl ClaimRepository {
    /// The claims that NAME each of `hashes` as the git ingester's do
    /// (`source` = `git-history` and `commit_hash`), oldest first, by commit
    /// hash. A hash that none names is absent. Only claims that `viewer` may
    /// read, in a group it writes, are seen.
    ///
    /// THE RULE. A claim listed here is not thereby the commit's claim: every
    /// live writer of the owning group may set both properties on any of its
    /// claims, whoever wrote it. What stands for a commit is decided by what no
    /// writer can change afterwards:
    /// - the submit record of the caller's own principal under the key
    ///   `git:<sha>` (migration 380), which answers a repeat; or
    /// - the claim store's find-or-create, which takes a claim for the packet
    ///   only when author and content are the packet's.
    ///
    /// So the ingester submits a commit as if this list were empty, and uses
    /// the list only to stop: a commit with neither of the two is refused when a
    /// current claim names it, when a claim that names it was replaced by a
    /// current one, or when its own claim (author and content are the packet's)
    /// is no longer current, since the submit would refuse that one part-way
    /// through. An operator then confirms a current claim by its id, or takes
    /// the name away. Author, content hash and first line are listed for that.
    /// Another claim that was replaced by none the caller writes stops nothing,
    /// because nobody could confirm it; the ingester reports it.
    ///
    /// A claim that waits for review, or was rejected, is no commit's claim and
    /// cannot be confirmed as one. It is listed with its state, because the
    /// ingester refuses the commit when such a claim names it: the submit would
    /// refuse a text that waits, and a text that a reviewer rejected is not
    /// stored again by a run.
    ///
    /// One statement for all the hashes on purpose: `properties ->>` is no index
    /// condition under row security, so each call reads the claims of the
    /// viewer's groups.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub async fn claims_naming_commits(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        hashes: &[String],
    ) -> Result<std::collections::BTreeMap<String, Vec<CommitNamingClaim>>, DbError> {
        let mut found = std::collections::BTreeMap::<String, Vec<CommitNamingClaim>>::new();
        if hashes.is_empty() {
            return Ok(found);
        }
        let sql = viewer.splice(
            "SELECT c.properties->>'commit_hash' AS commit_hash, \
                    COALESCE(c.is_current, true) AS is_current, \
                    c.id AS named_id, c.agent_id AS named_agent_id, \
                    encode(c.content_hash, 'hex') AS named_content_hash, \
                    left(split_part(c.content, E'\\n', 1), 200) AS named_first_line, \
                    NULLIF(c.candidate_state::text, 'committed') AS named_candidate_state, \
                    r.id AS by_id, r.agent_id AS by_agent_id, \
                    encode(r.content_hash, 'hex') AS by_content_hash, \
                    left(split_part(r.content, E'\\n', 1), 200) AS by_first_line, \
                    NULLIF(r.candidate_state::text, 'committed') AS by_candidate_state, \
                    COALESCE(NOT c.is_current AND c.retired_kind = ANY($3), false) \
                         AS replaced \
               FROM claims c \
               LEFT JOIN LATERAL ( \
                    WITH RECURSIVE line(id) AS ( \
                         SELECT c.retired_into \
                          WHERE NOT c.is_current AND c.retired_kind = ANY($3) \
                         UNION \
                         SELECT k.retired_into FROM line JOIN claims k ON k.id = line.id \
                          WHERE NOT k.is_current AND k.retired_kind = ANY($3) \
                                /* {VISIBILITY:k} */) \
                    SELECT k.id, k.agent_id, k.content_hash, k.content, k.candidate_state \
                      FROM line JOIN claims k ON k.id = line.id \
                     WHERE COALESCE(k.is_current, true) AND k.owner_group_id = ANY($2) \
                           /* {VISIBILITY:k} */ \
                     LIMIT 1) r ON true \
              WHERE c.owner_group_id = ANY($2) \
                AND c.properties->>'source' = 'git-history' \
                AND c.properties->>'commit_hash' = ANY($1) \
                /* {VISIBILITY:c} */ \
              ORDER BY c.created_at, c.id",
            4,
        );
        let mut q = sqlx::query(&sql)
            .bind(hashes)
            .bind(viewer.writable_groups())
            .bind([
                super::RETIRED_KIND_REVISION,
                // A revision typed afterwards from its link (398).
                "replaced",
                super::RETIRED_KIND_IDENTITY,
                super::RETIRED_KIND_MERGE,
            ]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        for row in q.fetch_all(conn).await? {
            // The columns of one claim, `named_*` or `by_*`, if there is one.
            let brief = |of: &str| -> Result<Option<ClaimBrief>, sqlx::Error> {
                let at = |column: &str| format!("{of}_{column}");
                let Some(claim_id) = row.try_get(at("id").as_str())? else {
                    return Ok(None);
                };
                Ok(Some(ClaimBrief {
                    claim_id,
                    agent_id: row.try_get(at("agent_id").as_str())?,
                    content_hash: row.try_get(at("content_hash").as_str())?,
                    first_line: row.try_get(at("first_line").as_str())?,
                    candidate_state: row.try_get(at("candidate_state").as_str())?,
                }))
            };
            let Some(claim) = brief("named")? else {
                continue;
            };
            found
                .entry(row.try_get("commit_hash")?)
                .or_default()
                .push(CommitNamingClaim {
                    claim,
                    is_current: row.try_get("is_current")?,
                    replaced_by: brief("by")?,
                    replaced: row.try_get("replaced")?,
                });
        }
        Ok(found)
    }

    /// Hybrid retrieval over current claims: RRF-fuse a dense
    /// (`claims.embedding`, HNSW) leg and a lexical (`content_tsv`, GIN) leg in
    /// one round-trip. Both legs share the `is_current` / `labels @> tags` /
    /// `agent_id` predicates, so the only difference is the relevance signal.
    /// `candidate_pool` caps each leg before fusion; `k_rrf` is the RRF constant.
    ///
    /// Retained at its original arity as a delegating wrapper over
    /// [`Self::search_hybrid_scoped_since`] so existing callers
    /// (`epigraph-mcp`'s `McpEmbedder::search_hybrid_scoped` novelty path)
    /// keep the call they already have. `None` = no creation-time window,
    /// which is the pre-existing behaviour exactly.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_hybrid_scoped(
        pool: &PgPool,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        query_text: &str,
        candidate_pool: i64,
        k_rrf: i64,
        limit: i64,
        tags: Option<&[String]>,
        agent_id: Option<Uuid>,
    ) -> Result<Vec<HybridHit>, DbError> {
        Self::search_hybrid_scoped_since(
            pool,
            viewer,
            query_embedding_pgvector,
            query_text,
            candidate_pool,
            k_rrf,
            limit,
            tags,
            agent_id,
            None,
        )
        .await
    }

    /// [`Self::search_hybrid_scoped`] plus an optional creation-time window.
    ///
    /// `since` is pushed into the WHERE clause of **both** the `dense` and
    /// `lex` CTEs, i.e. ABOVE their `LIMIT $3`. This placement is the whole
    /// point: each leg caps its candidate pool before fusion, so a window
    /// applied to the fused output would first let `candidate_pool`
    /// pre-window rows consume the entire pool and then discard them,
    /// returning `[]` for a query that has a real answer. An empty result
    /// reads to the caller as "nothing changed" — the exact inverse of the
    /// truth — so this is a correctness requirement, not an optimisation.
    ///
    /// The predicate is `created_at`, never `updated_at`:
    /// [`Self::batch_update_truth_values`] bumps `updated_at` on every claim a
    /// belief recomputation touches without changing its content, so an
    /// `updated_at` window would report the whole recomputed corpus as new.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_hybrid_scoped_since<'a, A>(
        executor: A,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        query_text: &str,
        candidate_pool: i64,
        k_rrf: i64,
        limit: i64,
        tags: Option<&[String]>,
        agent_id: Option<Uuid>,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<HybridHit>, DbError>
    where
        A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
    {
        Self::search_hybrid_scoped_since_in_theme(
            executor,
            viewer,
            query_embedding_pgvector,
            query_text,
            candidate_pool,
            k_rrf,
            limit,
            0,
            tags,
            agent_id,
            since,
            None,
        )
        .await
    }

    /// [`Self::search_hybrid_scoped_since`] plus an optional `claims.theme_id`
    /// narrowing and an `offset` for paging the fused output.
    ///
    /// `theme_id` is pushed into **both** the `dense` and `lex` CTEs, above
    /// their `LIMIT $3`, for exactly the reason spelled out on
    /// `search_hybrid_scoped_since` for `since`: a theme predicate applied to
    /// the fused output would let `candidate_pool` off-theme rows consume the
    /// whole pool and then be discarded, returning `[]` for a theme that has a
    /// real answer. Off-theme rows must never enter the pool in the first
    /// place.
    ///
    /// `offset` pages the fused output so a caller can walk one theme to
    /// exhaustion (the stated requirement of backlog `c95a2509`). For that walk
    /// to be sound the final `ORDER BY` must be TOTAL, so it carries a
    /// `claim_id` tiebreaker: `rrf_score` is a sum of `1/(k+rank)` terms and
    /// ties are common (two claims appearing in the same pair of legs at
    /// mirrored ranks collide exactly), and under a non-total sort Postgres may
    /// return tied rows in a different order per page — showing the caller one
    /// claim twice and another never.
    ///
    /// ## Both legs break ties on `claims.id` (backlog 0a986628)
    ///
    /// Each leg cuts its candidates at `LIMIT $3` and ranks them with
    /// `row_number()`. Rows that tie on the leg's score (equal `ts_rank_cd`,
    /// which is common for short texts, or equal distance, as exact duplicates
    /// have) used to come out in physical scan order. Which tied rows won the
    /// last pool slots, and which rank each got, was then not a function of
    /// the data: an `UPDATE` that moved a row on disk could change the page.
    ///
    /// Both legs now order by their score, then `c.id`, the key the fused
    /// `ORDER BY` and [`Self::search_lexical_scoped_since_in_theme`] already
    /// use. One SHARED key keeps the legs correlated: a group of rows tied in
    /// both legs (duplicates) is ordered the same way in each, so the lowest
    /// ids take both legs' pool slots and the group scores `2/(k+r)` in id
    /// order. Independent tie orders could instead keep a duplicate in one
    /// leg's pool and drop it from the other's.
    ///
    /// The dense cut stays on the HNSW index: `dense_scan` orders by distance
    /// alone (the order the index yields) and takes `FETCH FIRST $3 ROWS WITH
    /// TIES`, so the whole tie group at the boundary comes back; `dense` then
    /// ranks those rows by `(distance, id)` and keeps `$3`. Ordering the scan
    /// itself by `(distance, id)` would need a sort above the index scan.
    ///
    /// An earlier attempt added `, c.id` to both legs and was reverted after
    /// `claim_search_hybrid::hybrid_fuses_both_legs_ranking_the_overlap_first`
    /// failed in 2 of 6 runs. That fixture tied its two lexical matches in BOTH
    /// legs (equal distance, equal `ts_rank_cd`) and passed only because the
    /// expected winner was inserted first; with random UUIDs an id key picked
    /// the other row about half the time. The fixture now has strict orders.
    ///
    /// ## Residual, recorded rather than fixed
    ///
    /// The lexical leg's cut is now a function of the data alone. The dense
    /// leg's is too on the exact pass; on the HNSW pass it is a function of
    /// the rows the approximate index reaches, and which members of a group of
    /// identical vectors it reaches depends on the graph's construction
    /// (insertion history), not on the data alone. The tie order among the
    /// rows it does reach is by id. One further exception is timing: the
    /// exact retry below runs under a timeout, so if it finishes for one page
    /// of a walk and times out for another, those pages rank different dense
    /// pools.
    ///
    /// ## The dense leg runs with pgvector's iterative HNSW scan (fdd8e494)
    ///
    /// The `dense` CTE is served by `idx_claims_embedding_hnsw`, and an HNSW
    /// index scan yields at most `hnsw.ef_search` rows (pgvector default 40)
    /// unless iterative scanning is on. Every scope predicate in the CTE —
    /// `labels @>`, `agent_id`, `since`, `theme_id` and the visibility splice —
    /// is applied AFTER that scan, so a scope rare among the ~40 nearest
    /// neighbours returned 0–2 dense rows (prod: `recall(tags=['backlog'])`
    /// matched one row via dense), and even unscoped recall could not fill a
    /// `candidate_pool` above 40. So the query runs in a short transaction that
    /// first sets, `is_local`:
    ///
    ///  - `hnsw.iterative_scan = strict_order` — keep scanning past
    ///    `ef_search` until `LIMIT $3` scope-matching rows are found.
    ///    `strict_order`, not `relaxed_order`: the scan's output stays exactly
    ///    distance-ordered, so the `LIMIT $3` cut and the `row_number()` ranks
    ///    behave as before and the paging argument above still holds.
    ///  - `hnsw.ef_search = clamp(candidate_pool, 40, 1000)` — the first
    ///    batch is already the whole pool for an unscoped query.
    ///
    /// The transaction is ROLLED BACK, not committed. On a caller's own
    /// transaction `begin()` opens a savepoint, and `RELEASE SAVEPOINT` would
    /// carry the `SET LOCAL` values up into the caller's transaction, where
    /// they would perturb any later HNSW read (e.g. the ef_search-tuned
    /// `THEME_COVERAGE_PROBE_K` probe). `ROLLBACK TO SAVEPOINT` reverts them;
    /// for a read-only statement the two are otherwise equivalent.
    ///
    /// ## Exact retry of a short dense leg (backlog 28b79b1e)
    ///
    /// The iterative scan still stops at `hnsw.max_scan_tuples` (default
    /// 20,000) or at its memory budget (`hnsw.scan_mem_multiplier` x
    /// `work_mem`), whichever comes first, so a scope whose share of embedded
    /// current claims is below about `candidate_pool / 20,000` (0.25% at a
    /// pool of 50), or a viewer with that many hidden rows nearer the query,
    /// under-filled the dense leg. The statement therefore reports the dense
    /// leg's size (`dense_count`) on every row, including the one NULL row it
    /// returns for an empty page, and a first pass whose dense leg holds fewer
    /// than `candidate_pool` rows runs once more as an exact scan, under a
    /// timeout that falls back to the first pass (`vector_scan` module doc).
    /// The trigger is the dense leg's size, not the fused page's, so it does
    /// not depend on `offset` and every page of a walk ranks the same pool,
    /// with one timing-dependent exception: the retry runs under a timeout,
    /// so if it finishes for one page of a walk and times out for another
    /// (load), those two pages rank different dense pools and a row can be
    /// skipped or repeated across them. The lexical leg is served by its GIN index through a bitmap scan, which
    /// the exact pass leaves enabled.
    ///
    /// Requires pgvector >= 0.8.0, the release that added
    /// `hnsw.iterative_scan`; check the deployed extension version before
    /// shipping. On an older extension the call is unsupported, and how it
    /// misbehaves depends on the backend: where the `vector` library is
    /// already loaded, pgvector has reserved the `hnsw.` GUC prefix and the
    /// `set_config` is expected to fail the whole call; on a fresh pooled
    /// backend the unknown name may be accepted as a placeholder and then
    /// discarded (with a WARNING) when the library loads, so the query runs
    /// silently without iterative scan.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_hybrid_scoped_since_in_theme<'a, A>(
        executor: A,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        query_text: &str,
        candidate_pool: i64,
        k_rrf: i64,
        limit: i64,
        offset: i64,
        tags: Option<&[String]>,
        agent_id: Option<Uuid>,
        since: Option<DateTime<Utc>>,
        theme_id: Option<Uuid>,
    ) -> Result<Vec<HybridHit>, DbError>
    where
        A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
    {
        let mut conn = executor.acquire().await?;
        Self::search_hybrid_scoped_since_in_theme_conn(
            &mut conn,
            viewer,
            query_embedding_pgvector,
            query_text,
            candidate_pool,
            k_rrf,
            limit,
            offset,
            tags,
            agent_id,
            since,
            theme_id,
        )
        .await
    }

    /// [`Self::search_hybrid_scoped_since_in_theme`] on a caller-supplied connection: the form a request
    /// reaches through `ScopedPool::read_as`, so every statement runs under
    /// the viewer's own session GUCs and row security agrees with the
    /// in-query predicate. The other form acquires and delegates here, so the
    /// statements exist once.
    ///
    /// # Errors
    /// As [`Self::search_hybrid_scoped_since_in_theme`].
    #[allow(clippy::too_many_arguments)]
    pub async fn search_hybrid_scoped_since_in_theme_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        query_text: &str,
        candidate_pool: i64,
        k_rrf: i64,
        limit: i64,
        offset: i64,
        tags: Option<&[String]>,
        agent_id: Option<Uuid>,
        since: Option<DateTime<Utc>>,
        theme_id: Option<Uuid>,
    ) -> Result<Vec<HybridHit>, DbError> {
        // The candidate count is not wanted here; any floor will do.
        Self::search_hybrid_page_conn(
            conn,
            viewer,
            query_embedding_pgvector,
            query_text,
            candidate_pool,
            k_rrf,
            limit,
            offset,
            tags,
            agent_id,
            since,
            theme_id,
            1.0,
        )
        .await
        .map(|page| page.hits)
    }

    /// [`Self::search_hybrid_scoped_since_in_theme_conn`] plus a count of the
    /// fused candidate pool before the page cut (backlog 8c511f13), so a
    /// caller can tell how much of the well-matched pool its page covers.
    ///
    /// `match_min_similarity` is the dense-similarity floor (`1 - cosine
    /// distance`) above which a dense candidate counts as well matched; every
    /// lexical candidate counts. See [`HybridCandidates`]. The count is taken
    /// in the same statement as the page, so the exact retry, when it runs,
    /// replaces both together.
    ///
    /// # Errors
    /// As [`Self::search_hybrid_scoped_since_in_theme`].
    #[allow(clippy::too_many_arguments)]
    pub async fn search_hybrid_page_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        query_text: &str,
        candidate_pool: i64,
        k_rrf: i64,
        limit: i64,
        offset: i64,
        tags: Option<&[String]>,
        agent_id: Option<Uuid>,
        since: Option<DateTime<Utc>>,
        theme_id: Option<Uuid>,
        match_min_similarity: f64,
    ) -> Result<HybridPage, DbError> {
        Self::search_hybrid_page_in_space_conn(
            conn,
            viewer,
            None,
            query_embedding_pgvector,
            query_text,
            candidate_pool,
            k_rrf,
            limit,
            offset,
            tags,
            agent_id,
            since,
            theme_id,
            match_min_similarity,
        )
        .await
    }

    /// [`Self::search_hybrid_page_conn`] with the dense leg over `space`'s
    /// vectors instead of `claims.embedding` (`None`, the default space, runs
    /// that function's statement unchanged). The query vector must be from
    /// the same space; the lexical leg does not depend on it.
    ///
    /// # Errors
    /// As [`Self::search_hybrid_scoped_since_in_theme`].
    #[allow(clippy::too_many_arguments)]
    pub async fn search_hybrid_page_in_space_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        space: Option<&StoredSpace>,
        query_embedding_pgvector: &str,
        query_text: &str,
        candidate_pool: i64,
        k_rrf: i64,
        limit: i64,
        offset: i64,
        tags: Option<&[String]>,
        agent_id: Option<Uuid>,
        since: Option<DateTime<Utc>>,
        theme_id: Option<Uuid>,
        match_min_similarity: f64,
    ) -> Result<HybridPage, DbError> {
        let tags_owned: Option<Vec<String>> = match tags {
            Some(t) if !t.is_empty() => Some(t.to_vec()),
            _ => None,
        };

        // BOTH CTEs are marked. The recursive hazard's flat cousin: filtering
        // only `dense` would let `lex` re-admit a row the viewer cannot read,
        // and the FULL OUTER JOIN would surface it. `splice` asserts both
        // markers resolve to the same bind ($12).
        let source = VectorSource::of(space);
        let (from, vector, present) = (
            source.relation_sql(),
            source.vector_sql(),
            source.present_sql(),
        );
        let sql = viewer.splice(
            &format!(
                r#"
            WITH dense_scan AS (
                SELECT c.id, {vector} <=> $1::vector AS dist
                FROM {from}
                WHERE {present} AND c.is_current
                  AND ($6::text[] IS NULL OR c.labels @> $6::text[])
                  AND ($7::uuid IS NULL OR c.agent_id = $7::uuid)
                  AND ($8::timestamptz IS NULL OR c.created_at >= $8::timestamptz)
                  AND ($10::uuid IS NULL OR c.theme_id = $10::uuid)
                  /* {{VISIBILITY:c}} */
                ORDER BY {vector} <=> $1::vector
                FETCH FIRST $3 ROWS WITH TIES
            ),
            dense AS (
                SELECT s.id,
                       row_number() OVER (ORDER BY s.dist, s.id) AS rank,
                       1 - s.dist AS cos
                FROM dense_scan s
                ORDER BY s.dist, s.id
                LIMIT $3
            ),
            lex AS (
                SELECT c.id,
                       row_number() OVER (
                           ORDER BY ts_rank_cd(c.content_tsv, q) DESC, c.id) AS rank
                FROM claims c, websearch_to_tsquery('english', $2) q
                WHERE c.content_tsv @@ q AND c.is_current
                  AND ($6::text[] IS NULL OR c.labels @> $6::text[])
                  AND ($7::uuid IS NULL OR c.agent_id = $7::uuid)
                  AND ($8::timestamptz IS NULL OR c.created_at >= $8::timestamptz)
                  AND ($10::uuid IS NULL OR c.theme_id = $10::uuid)
                  /* {{VISIBILITY:c}} */
                ORDER BY ts_rank_cd(c.content_tsv, q) DESC, c.id
                LIMIT $3
            ),
            pool AS (
                SELECT COALESCE(d.id, l.id) AS claim_id,
                       (COALESCE(1.0/($4 + d.rank), 0)
                        + COALESCE(1.0/($4 + l.rank), 0))::float8 AS rrf_score,
                       d.cos::float8 AS dense_similarity,
                       (l.rank IS NOT NULL) AS in_lexical
                FROM dense d
                FULL OUTER JOIN lex l ON d.id = l.id
            ),
            fused AS (
                SELECT p.* FROM pool p
                ORDER BY p.rrf_score DESC, p.claim_id
                LIMIT $5 OFFSET $9
            )
            SELECT (SELECT count(*) FROM dense)::int8 AS dense_count,
                   (SELECT count(*) FROM pool p
                     WHERE p.in_lexical
                        OR (p.dense_similarity >= $11::float8
                            AND p.dense_similarity <> 'NaN'::float8))::int8
                       AS matched_count,
                   COALESCE((SELECT count(*) FROM lex) >= $3
                    OR ((SELECT count(*) FROM dense) >= $3
                        AND (SELECT bool_and(d.cos >= $11::float8
                                             AND d.cos <> 'NaN'::float8)
                               FROM dense d)), false)
                       AS pool_saturated,
                   f.claim_id, f.rrf_score, f.dense_similarity, f.in_lexical
            FROM (SELECT 1) one
            LEFT JOIN fused f ON true
            ORDER BY f.rrf_score DESC, f.claim_id
            "#
            ),
            12,
        );
        // A macro, not a closure: a closure returning a query that borrows its
        // captures, held across `.await`, makes the future not `Send`.
        macro_rules! build {
            () => {{
                let mut q = sqlx::query_as::<_, HybridPageRow>(&sql)
                    .bind(query_embedding_pgvector) // $1
                    .bind(query_text) // $2
                    .bind(candidate_pool) // $3
                    .bind(k_rrf) // $4
                    .bind(limit) // $5
                    .bind(tags_owned.clone()) // $6
                    .bind(agent_id) // $7
                    .bind(since) // $8
                    .bind(offset) // $9
                    .bind(theme_id) // $10
                    .bind(match_min_similarity); // $11
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g); // $12
                }
                q
            }};
        }

        // See "The dense leg runs with pgvector's iterative HNSW scan" above.
        let mut tx =
            begin_iterative_hnsw(&mut *conn, hnsw_ef_search_for_pool(candidate_pool)).await?;
        let fetched = build!().fetch_all(&mut *tx).await;
        tx.rollback().await?;
        let mut rows = fetched?;
        // See "Exact retry of a short dense leg" above. The trigger is the
        // dense leg's own size, which does not depend on `offset`, so every
        // page of a walk takes the same path.
        let dense_count = rows.first().map_or(0, |r| r.dense_count);
        let mut dense_retry_fell_back = false;
        if dense_count < candidate_pool {
            let mut tx = begin_exact_vector_scan(&mut *conn).await?;
            let retried = build!().fetch_all(&mut *tx).await;
            tx.rollback().await?;
            // Any error but the retry's timeout propagates below, so on the
            // `Ok` path an error here means the first pass's rows came back.
            dense_retry_fell_back = retried.is_err();
            rows = exact_retry_or_first_pass(retried, rows, "search_hybrid_scoped_since_in_theme")?;
        }

        let candidates = HybridCandidates::from_statement(rows.first(), dense_retry_fell_back);
        Ok(HybridPage {
            hits: rows
                .into_iter()
                .filter_map(HybridPageRow::into_hit)
                .collect(),
            candidates,
        })
    }
}

#[cfg(test)]
mod hybrid_candidates_tests;
